"""Exercise current core APIs independently of the minimum-version pytest harness."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
import tempfile
from types import MappingProxyType, SimpleNamespace
import unittest
from unittest.mock import AsyncMock

import probatio
from homeassistant.config_entries import ConfigEntries, ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import Unauthorized

from custom_components.brunata_online import BrunataDataCoordinator
from custom_components.brunata_online.config_flow import BrunataOnlineConfigFlow
from custom_components.brunata_online.frontend import _register_static_path
from custom_components.brunata_online.panel import (
    websocket_panel_data,
    websocket_update_panel_settings,
)
from custom_components.brunata_online.services import (
    async_setup_services,
    async_unload_services,
)
from custom_components.brunata_online.sensor import (
    BrunataAggregateHeatingEnergySensor,
    BrunataWaterLitresSensor,
    async_setup_entry as async_setup_sensors,
)


class CoreCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    """Use real core schemas, services, config entries, and HTTP routes."""

    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.hass = HomeAssistant(self.directory.name)
        self.hass.config_entries = ConfigEntries(self.hass, {})

    async def asyncTearDown(self):
        await self.hass.async_stop(force=True)
        self.directory.cleanup()

    async def test_user_form_accepts_credentials(self):
        flow = BrunataOnlineConfigFlow()
        flow.hass = self.hass
        result = await flow.async_step_user()
        credentials = {"username": "user@example.com", "password": "secret"}
        self.assertEqual(result["data_schema"](credentials), credentials)
        with self.assertRaises(probatio.Invalid):
            result["data_schema"]({"username": "user@example.com"})

    async def test_options_form_accepts_a_positive_factor_or_nothing(self):
        flow = BrunataOnlineConfigFlow.async_get_options_flow(
            SimpleNamespace(options={"kwh_per_unit": 2.0})
        )
        flow.hass = self.hass
        schema = (await flow.async_step_init())["data_schema"]
        self.assertEqual(schema({"kwh_per_unit": 1.25}), {"kwh_per_unit": 1.25})
        self.assertEqual(schema({}), {})
        with self.assertRaises(probatio.Invalid):
            schema({"kwh_per_unit": 0})

    async def test_report_and_csv_actions_validate_and_respond(self):
        await async_setup_services(self.hass)
        response = await self.hass.services.async_call(
            "brunata_online", "generate_report", {}, blocking=True, return_response=True
        )
        self.assertEqual(response, {"period": "week", "accounts": []})
        csv_response = await self.hass.services.async_call(
            "brunata_online", "export_csv", {}, blocking=True, return_response=True
        )
        self.assertEqual(csv_response["content"], "account,meter,date,value\r\n")
        with self.assertRaises(probatio.Invalid):
            await self.hass.services.async_call(
                "brunata_online",
                "generate_report",
                {"period": "invalid"},
                blocking=True,
                return_response=True,
            )
        await async_unload_services(self.hass)
        self.assertFalse(self.hass.services.has_service("brunata_online", "refresh"))

    async def test_panel_settings_schema_accepts_and_rejects_messages(self):
        schema = websocket_update_panel_settings._ws_schema
        message = {
            "id": 1,
            "type": "brunata_online/panel_settings/update",
            "settings": {"precision": 3},
        }
        self.assertEqual(schema(message), message)
        with self.assertRaises(probatio.Invalid):
            schema({**message, "settings": "invalid"})

    async def test_panel_still_requires_an_administrator(self):
        connection = SimpleNamespace(user=SimpleNamespace(is_admin=False))
        with self.assertRaises(Unauthorized):
            websocket_panel_data(
                self.hass, connection, {"id": 1, "type": "brunata_online/panel_data"}
            )

    async def test_coordinator_keeps_explicit_entry_and_fetches_data(self):
        entry = ConfigEntry(
            data={},
            discovery_keys=MappingProxyType({}),
            domain="brunata_online",
            minor_version=1,
            options={},
            source="user",
            subentries_data=None,
            title="Home",
            unique_id=None,
            version=2,
        )
        client = SimpleNamespace(
            async_fetch_data=AsyncMock(
                return_value={
                    "meters": [
                        {
                            "meter": {
                                "meterId": "heat-1",
                                "allocationUnit": "O",
                                "unit": "4",
                            },
                            "reading": {"value": 120},
                        }
                    ],
                    "meter_history_30d": {
                        "heat-1|||O": [
                            {
                                "date": (
                                    date.today() - timedelta(days=days)
                                ).isoformat(),
                                "value": value,
                            }
                            for days, value in ((14, 100), (7, 108), (0, 120))
                        ]
                    },
                }
            )
        )
        coordinator = BrunataDataCoordinator(self.hass, client, entry)
        self.assertIs(coordinator.config_entry, entry)
        await coordinator.async_refresh()
        self.assertTrue(coordinator.last_update_success)
        sensor = BrunataAggregateHeatingEnergySensor(coordinator)
        self.assertTrue(sensor.available)
        self.assertEqual(sensor.native_value, 120)
        self.assertEqual(sensor.native_unit_of_measurement, "kWh")
        self.assertEqual(sensor.state_class, "total_increasing")
        self.hass.data["brunata_online"] = {entry.entry_id: coordinator}
        await async_setup_services(self.hass)
        response = await self.hass.services.async_call(
            "brunata_online", "generate_report", {}, blocking=True, return_response=True
        )
        report = response["accounts"][0]["meters"][0]
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["current"], 12)
        self.assertEqual(report["previous"], 8)
        await coordinator.async_shutdown()

    async def test_water_sensors_have_separate_litre_entities(self):
        entry = ConfigEntry(
            data={},
            discovery_keys=MappingProxyType({}),
            domain="brunata_online",
            minor_version=1,
            options={},
            source="user",
            subentries_data=None,
            title="Home",
            unique_id=None,
            version=2,
        )
        coordinator = BrunataDataCoordinator(self.hass, None, entry)
        today = date.today()
        rows = [
            {
                "meter": {
                    "meterId": name,
                    "meterSequenceNo": "1",
                    "meterNo": name,
                    "allocationUnit": medium,
                    "unit": unit,
                },
                "reading": {"value": value, "readingDate": today.isoformat()},
            }
            for name, medium, unit, value in (
                ("cold", "K", "8", 1.25),
                ("hot", "W", "8", 0.75),
                ("heat", "O", "4", 120),
            )
        ]
        coordinator.data = {
            "meters": rows,
            "meter_history_30d": {
                f"{name}|1|{name}|{medium}": [
                    {
                        "date": (today - timedelta(days=day)).isoformat(),
                        "value": value - day / 1000,
                    }
                    for day in range(62, -1, -1)
                ]
                for name, medium, value in (("cold", "K", 1.25), ("hot", "W", 0.75))
            },
        }
        self.hass.data["brunata_online"] = {entry.entry_id: coordinator}
        entities = []
        await async_setup_sensors(self.hass, entry, entities.extend)
        litres = [
            entity
            for entity in entities
            if isinstance(entity, BrunataWaterLitresSensor)
        ]
        self.assertTrue(litres)
        for entity in litres:
            self.assertEqual(entity.native_unit_of_measurement, "L")
            self.assertEqual(entity.native_value, entity._source.native_value * 1000)
            self.assertEqual(entity.device_info, entity._source.device_info)
            self.assertEqual(entity.state_class, entity._source.state_class)
        by_name = {entity.name: entity for entity in litres}
        self.assertEqual(by_name["Cold water (litres)"].native_value, 1250)
        self.assertEqual(by_name["Hot water (litres)"].native_value, 750)
        self.assertEqual(by_name["Brunata Water total (litres)"].native_value, 2000)
        self.assertAlmostEqual(
            by_name["Brunata Water last 1 day (litres)"].native_value, 2
        )
        ids = [entity.unique_id for entity in entities]
        self.assertEqual(len(ids), len(set(ids)))
        count = len(entities)
        coordinator.async_set_updated_data(coordinator.data)
        self.assertEqual(len(entities), count)
        # A missing source stays unknown; it must not become a zero-litre total.
        rows[0]["reading"]["value"] = None
        coordinator.data["meter_history_30d"] = {}
        self.assertIsNone(by_name["Cold water (litres)"].native_value)
        self.assertIsNone(by_name["Brunata Water total (litres)"].native_value)
        rows[0]["reading"]["value"] = 0
        self.assertEqual(by_name["Cold water (litres)"].native_value, 0)
        coordinator.last_update_success = False
        self.assertFalse(by_name["Cold water (litres)"].available)
        await coordinator.async_shutdown()

    async def test_panel_static_assets_register_with_core_http_server(self):
        from homeassistant.components.http import HomeAssistantHTTP
        from homeassistant.components.http.cors import setup_cors

        self.hass.http = HomeAssistantHTTP(
            self.hass,
            server_host="127.0.0.1",
            server_port=0,
            ssl_certificate=None,
            ssl_peer_certificate=None,
            ssl_key=None,
            trusted_proxies=[],
            ssl_profile="modern",
        )
        setup_cors(self.hass.http.app, [])
        asset = Path(self.directory.name) / "panel.js"
        asset.write_text("export const ready = true;", encoding="utf-8")
        await _register_static_path(self.hass, "/brunata-test.js", asset)
        self.assertTrue(
            any(
                route.resource.canonical == "/brunata-test.js"
                for route in self.hass.http.app.router.routes()
            )
        )
