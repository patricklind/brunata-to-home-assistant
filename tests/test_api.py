"""Regression tests for the Brunata API client."""

from __future__ import annotations

import asyncio
import csv
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import sys
import types
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).parents[1]


def _load_module(name: str, relative_path: str):
    path = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


if importlib.util.find_spec("aiohttp") is None:
    aiohttp = types.ModuleType("aiohttp")

    class ClientError(Exception):
        pass

    class ClientResponseError(ClientError):
        status = 500

    class ClientSession:
        pass

    class ClientTimeout:
        def __init__(self, **kwargs):
            self.options = kwargs

    aiohttp.ClientError = ClientError
    aiohttp.ClientResponseError = ClientResponseError
    aiohttp.ClientSession = ClientSession
    aiohttp.ClientTimeout = ClientTimeout
    sys.modules["aiohttp"] = aiohttp


package = types.ModuleType("custom_components")
package.__path__ = [str(ROOT / "custom_components")]
integration = types.ModuleType("custom_components.brunata_online")
integration.__path__ = [str(ROOT / "custom_components" / "brunata_online")]
sys.modules["custom_components"] = package
sys.modules["custom_components.brunata_online"] = integration

_load_module(
    "custom_components.brunata_online.number",
    "custom_components/brunata_online/number.py",
)
api = _load_module(
    "custom_components.brunata_online.api",
    "custom_components/brunata_online/api.py",
)
debug_client = _load_module("brunata_debug_client", "fetch_brunata_data.py")


class CredentialPostUrlTests(unittest.TestCase):
    """Ensure credentials can only be submitted to Brunata's Keycloak realm."""

    def test_accepts_expected_keycloak_action(self) -> None:
        api._validate_credential_post_url(
            "https://online.brunata.com/iam/realms/online-prod/"
            "login-actions/authenticate?session_code=abc"
        )

    def test_rejects_external_or_malformed_actions(self) -> None:
        unsafe_urls = (
            "https://evil.example/login-actions/authenticate",
            "http://online.brunata.com/iam/realms/online-prod/"
            "login-actions/authenticate",
            "https://online.brunata.com:444/iam/realms/online-prod/"
            "login-actions/authenticate",
            "https://online.brunata.com:invalid/iam/realms/online-prod/"
            "login-actions/authenticate",
        )
        for url in unsafe_urls:
            with self.subTest(url=url), self.assertRaises(api.BrunataAuthError):
                api._validate_credential_post_url(url)


class ApiRequestTests(unittest.IsolatedAsyncioTestCase):
    """Verify token expiry recovery through real request control flow."""

    class Response:
        def __init__(self, status):
            self.status = status

        async def __aenter__(self):
            await asyncio.sleep(0)
            return self

        async def __aexit__(self, *args):
            return False

        def raise_for_status(self):
            if self.status == 401:
                error = api.ClientResponseError.__new__(api.ClientResponseError)
                error.status = 401
                raise error

        async def json(self):
            return {"ok": True}

    def client(self, always_unauthorized=False):
        def get(url, **kwargs):
            expired = kwargs["headers"]["Authorization"] == "Bearer old"
            return self.Response(401 if expired or always_unauthorized else 200)

        session = types.SimpleNamespace(get=Mock(side_effect=get))
        client = api.BrunataOnlineClient("user", "password", session)
        client._update_token_state(
            {
                "access_token": "old",
                "expires_in": 3600,
                "refresh_token": "refresh",
                "refresh_token_expires_in": 7200,
            }
        )

        async def refresh(token):
            await asyncio.sleep(0)
            return {
                "access_token": "new",
                "expires_in": 3600,
                "refresh_token": "refresh",
                "refresh_token_expires_in": 7200,
            }

        client._refresh_tokens = AsyncMock(side_effect=refresh)
        return client, session

    async def test_one_attempt_request_retries_after_token_refresh(self):
        client, session = self.client()
        self.assertEqual(
            await client._api_get_json("/consumer", max_attempts=1), {"ok": True}
        )
        self.assertEqual(session.get.call_count, 2)
        self.assertEqual(client._refresh_tokens.await_count, 1)

    async def test_parallel_rejections_share_one_token_refresh(self):
        client, session = self.client()
        result = await asyncio.gather(
            *(client._api_get_json("/consumer", max_attempts=1) for _ in range(4))
        )
        self.assertEqual(result, [{"ok": True}] * 4)
        self.assertEqual(client._refresh_tokens.await_count, 1)

    async def test_repeated_rejection_is_bounded_and_reports_auth_failure(self):
        client, session = self.client(always_unauthorized=True)
        with self.assertRaises(api.BrunataAuthError):
            await client._api_get_json("/consumer", max_attempts=1)
        self.assertEqual(session.get.call_count, 2)
        self.assertEqual(client._refresh_tokens.await_count, 1)

    def test_date_candidates_always_include_a_time(self):
        for candidates in (
            api.BrunataOnlineClient._build_date_candidates(),
            debug_client.build_date_candidates(),
        ):
            self.assertTrue(candidates)
            self.assertTrue(all("T" in value for value in candidates))
            self.assertEqual(len(candidates), len(set(candidates)))


class HistoryCacheTests(unittest.IsolatedAsyncioTestCase):
    """Verify partial history refreshes do not erase valid cached totals."""

    async def test_history_uses_actual_reading_date_and_deduplicates(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        today = datetime.now(timezone.utc).date().isoformat()
        row = {
            "meter": {"meterId": "one"},
            "reading": {"value": 120, "readingDate": today},
        }
        client._api_get_json = AsyncMock(return_value=[row])
        history, _ = await client._get_meter_history_30d([row])
        points = history[client._meter_history_key(row)]
        self.assertEqual(points, [{"date": today, "value": 120, "reading_date": today}])

    async def test_history_timeout_preserves_completed_days(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        today = datetime.now(timezone.utc).date().isoformat()
        row = {
            "meter": {"meterId": "one"},
            "reading": {"value": 120, "readingDate": today},
        }
        cancelled = asyncio.Event()
        waiting = asyncio.Event()

        async def fake_get_json(path, params=None, **kwargs):
            if params["startdate"].startswith(today):
                return [row]
            try:
                await waiting.wait()
            finally:
                cancelled.set()

        client._api_get_json = fake_get_json
        # Schedule today's request first so a completed response is present
        # while the other days intentionally exceed the bounded fetch budget.
        client._history_cache = {}
        with patch.object(api, "HISTORY_DAYS_BACK", 1), patch.object(
            api, "HISTORY_FETCH_TIMEOUT", 0.02
        ):
            history, metadata = await client._get_meter_history_30d([row])
        self.assertEqual(history[client._meter_history_key(row)][0]["value"], 120)
        self.assertTrue(metadata["timeout"])
        self.assertEqual(metadata["failed_days"], 1)
        self.assertTrue(cancelled.is_set())
        self.assertIsNone(client._history_updated_at)

    async def test_fetch_exception_publishes_cached_history_and_fallback(self) -> None:
        for error in (TimeoutError(), RuntimeError("history unavailable")):
            with self.subTest(error=type(error).__name__):
                client = api.BrunataOnlineClient("user", "password", None)
                row = {"meter": {"meterId": "one"}, "reading": {"value": None}}
                key = client._meter_history_key(row)
                client._history_cache = {key: [{"date": "2026-12-01", "value": 42}]}
                client._ensure_access_token = AsyncMock()
                client._api_get_json = AsyncMock(return_value={})
                client._get_best_meter_rows = AsyncMock(return_value=(None, [row], []))
                client._get_meter_history_30d = AsyncMock(side_effect=error)
                payload = await client.async_fetch_data()
                self.assertEqual(payload["meter_history_30d"], client._history_cache)
                self.assertEqual(payload["meters"][0]["reading"]["value"], 42)
                self.assertTrue(payload["meter_history_meta"]["stale_cache"])

    async def test_partial_refresh_merges_cached_days(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        today = datetime.now(timezone.utc).date()
        cached_day = (today - timedelta(days=1)).isoformat()
        meter = {
            "meterId": "old-transmitter",
            "meterSequenceNo": "1",
            "meterNo": "water-meter",
            "allocationUnit": "W",
        }
        row = {"meter": meter, "reading": {"value": None}}
        meter_key = client._meter_history_key(row)
        client._history_cache = {
            meter_key: [{"date": cached_day, "value": 42.5, "reading_date": cached_day}]
        }

        async def fake_get_json(path, params=None, **kwargs):
            await asyncio.sleep(0)
            if params and str(params["startdate"]).startswith(today.isoformat()):
                return [
                    {
                        "meter": meter,
                        "reading": {
                            "value": 43.0,
                            "readingDate": today.isoformat(),
                        },
                    }
                ]
            raise api.ClientError("simulated unavailable history day")

        client._api_get_json = fake_get_json
        history, metadata = await client._get_meter_history_30d([row])

        self.assertGreater(metadata["failed_days"], 0)
        self.assertEqual(
            [point["date"] for point in history[meter_key]],
            [cached_day, today.isoformat()],
        )
        self.assertEqual(history[meter_key][0]["value"], 42.5)

    async def test_dismount_day_is_queried_outside_rolling_window(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        dismount_day = (
            datetime.now(timezone.utc).date() - timedelta(days=90)
        ).isoformat()
        meter = {
            "meterId": "old-transmitter",
            "meterSequenceNo": "1",
            "meterNo": "water-meter",
            "allocationUnit": "W",
            "dismountedDate": f"{dismount_day}T12:00:00+00:00",
        }
        row = {"meter": meter, "reading": {"value": None}}

        async def fake_get_json(path, params=None, **kwargs):
            await asyncio.sleep(0)
            if params and str(params["startdate"]).startswith(dismount_day):
                return [
                    {
                        "meter": meter,
                        "reading": {
                            "value": 84.25,
                            "readingDate": meter["dismountedDate"],
                        },
                    }
                ]
            return []

        client._api_get_json = fake_get_json
        history, metadata = await client._get_meter_history_30d([row])
        meter_key = client._meter_history_key(row)

        self.assertEqual(metadata["failed_days"], 0)
        self.assertEqual(history[meter_key][0]["date"], dismount_day)
        self.assertEqual(history[meter_key][0]["value"], 84.25)


class CurrentMeterSelectionTests(unittest.IsolatedAsyncioTestCase):
    """Verify current values are selected independently for each meter."""

    async def test_short_timeouts_get_one_normal_budget_recovery(self):
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-08-01", "2026-08-02"]
        row = {"meter": {"meterId": "cold"}, "reading": {"value": 10}}
        calls = []

        async def fetch(path, params=None, **kwargs):
            calls.append((params["startdate"], kwargs["timeout"]))
            if kwargs["timeout"] is api.METER_REQUEST_TIMEOUT:
                raise TimeoutError()
            return [row]

        client._api_get_json = fetch
        _, rows, _ = await client._get_best_meter_rows()
        self.assertEqual(rows, [row])
        self.assertEqual(len(calls), 3)
        self.assertIs(calls[-1][1], api.REQUEST_TIMEOUT)

    async def test_failed_timeouts_report_the_cause(self):
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-08-01"]
        client._api_get_json = AsyncMock(side_effect=TimeoutError())
        with self.assertRaisesRegex(api.BrunataConnectionError, "timeout: 2"):
            await client._get_best_meter_rows()

    async def test_temporary_server_failure_can_recover(self):
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-08-01"]
        error = api.ClientResponseError.__new__(api.ClientResponseError)
        error.status = 503
        error.message = "service temporarily unavailable"
        error.request_info = types.SimpleNamespace(
            real_url="https://online.brunata.com"
        )
        row = {"meter": {"meterId": "cold"}, "reading": {"value": 10}}
        client._api_get_json = AsyncMock(side_effect=[error, [row]])
        _, rows, _ = await client._get_best_meter_rows()
        self.assertEqual(rows, [row])
        self.assertEqual(client._api_get_json.await_count, 2)

    async def test_forbidden_and_rate_limited_responses_are_not_retried(self):
        for status in (403, 429):
            with self.subTest(status=status):
                client = api.BrunataOnlineClient("user", "password", None)
                client._build_date_candidates = lambda: ["2026-08-01"]
                error = api.ClientResponseError.__new__(api.ClientResponseError)
                error.status = status
                error.message = "sensitive provider message"
                error.request_info = types.SimpleNamespace(
                    real_url="https://private.example"
                )
                client._api_get_json = AsyncMock(side_effect=error)
                with self.assertRaises(api.BrunataConnectionError) as caught:
                    await client._get_best_meter_rows()
                self.assertIn(f"HTTP {status}", str(caught.exception))
                self.assertNotIn("sensitive", str(caught.exception))
                self.assertNotIn("private.example", str(caught.exception))
                self.assertEqual(client._api_get_json.await_count, 1)

    async def test_healthy_meter_response_does_not_use_recovery_request(self):
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-08-01"]
        row = {"meter": {"meterId": "cold"}, "reading": {"value": 10}}
        client._api_get_json = AsyncMock(return_value=[row])
        _, rows, _ = await client._get_best_meter_rows()
        self.assertEqual(rows, [row])
        self.assertEqual(client._api_get_json.await_count, 1)

    async def test_recovery_auth_failure_still_requests_reauthentication(self):
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-08-01"]
        client._api_get_json = AsyncMock(
            side_effect=[TimeoutError(), api.BrunataAuthError("authentication failed")]
        )
        with self.assertRaises(api.BrunataAuthError):
            await client._get_best_meter_rows()

    async def test_all_failed_meter_requests_raise_instead_of_returning_empty(self):
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-08-01", "2026-08-02"]

        async def fail(*args, **kwargs):
            raise api.ClientError("unavailable")

        client._api_get_json = fail
        with self.assertRaises(api.BrunataConnectionError):
            await client._get_best_meter_rows()

    async def test_auth_failure_is_preserved_when_no_meter_request_succeeds(self):
        client = api.BrunataOnlineClient("user", "password", None)

        async def fail(*args, **kwargs):
            raise api.BrunataAuthError("credentials rejected")

        client._api_get_json = fail
        with self.assertRaises(api.BrunataAuthError):
            await client._get_best_meter_rows()

    async def test_non_list_meter_responses_do_not_count_as_success(self):
        client = api.BrunataOnlineClient("user", "password", None)

        async def invalid(*args, **kwargs):
            return {"error": "unexpected response"}

        client._api_get_json = invalid
        with self.assertRaisesRegex(
            api.BrunataConnectionError, "unexpected dict response"
        ):
            await client._get_best_meter_rows()

    async def test_uses_newest_valid_reading_per_meter(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-07-01", "2026-08-01"]

        cold_meter = {"meterId": "cold", "allocationUnit": "K"}
        hot_meter = {"meterId": "hot", "allocationUnit": "W"}
        responses = {
            "2026-07-01": [
                {
                    "meter": cold_meter,
                    "reading": {"value": 100, "readingDate": "2026-07-01"},
                },
                {
                    "meter": hot_meter,
                    "reading": {"value": 20, "readingDate": "2026-07-01"},
                },
            ],
            "2026-08-01": [
                {
                    "meter": cold_meter,
                    "reading": {"value": 110, "readingDate": "2026-08-01"},
                },
                {
                    "meter": hot_meter,
                    "reading": {"value": 25, "readingDate": "2026-08-15"},
                },
            ],
        }

        async def fake_get_json(path, params=None, **kwargs):
            return responses[str(params["startdate"])]

        client._api_get_json = fake_get_json
        best_date, rows, _attempts = await client._get_best_meter_rows()
        values = {row["meter"]["meterId"]: row["reading"]["value"] for row in rows}

        self.assertEqual(best_date, "2026-08-01")
        self.assertEqual(values, {"cold": 110, "hot": 25})

    async def test_newer_empty_reading_does_not_replace_valid_value(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: ["2026-07-01", "2026-08-01"]
        meter = {"meterId": "cold", "allocationUnit": "K"}

        async def fake_get_json(path, params=None, **kwargs):
            if params["startdate"] == "2026-07-01":
                return [
                    {
                        "meter": meter,
                        "reading": {"value": 100, "readingDate": "2026-07-01"},
                    }
                ]
            return [{"meter": meter, "reading": {"value": None}}]

        client._api_get_json = fake_get_json
        _best_date, rows, _attempts = await client._get_best_meter_rows()

        self.assertEqual(rows[0]["reading"]["value"], 100)

    async def test_date_candidates_are_fetched_concurrently(self) -> None:
        client = api.BrunataOnlineClient("user", "password", None)
        client._build_date_candidates = lambda: [
            "2026-08-01",
            "2026-08-02",
            "2026-08-03",
            "2026-08-04",
        ]
        active_requests = 0
        maximum_active_requests = 0

        async def fake_get_json(path, params=None, **kwargs):
            nonlocal active_requests, maximum_active_requests
            active_requests += 1
            maximum_active_requests = max(maximum_active_requests, active_requests)
            await asyncio.sleep(0)
            active_requests -= 1
            return []

        client._api_get_json = fake_get_json
        await client._get_best_meter_rows()

        self.assertGreater(maximum_active_requests, 1)


class DebugClientMeterSelectionTests(unittest.TestCase):
    """Keep the standalone export client consistent with the integration."""

    def test_csv_export_neutralizes_formulas_in_all_text_columns(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "meters.csv"
            debug_client.write_csv(
                path,
                [{"placement": "  =1+1", "meter_no": "\tname", "reading_value": 0}],
            )
            with path.open(newline="", encoding="utf-8") as stream:
                row = next(csv.DictReader(stream))
            self.assertEqual(row["placement"], "'  =1+1")
            self.assertEqual(row["meter_no"], "'\tname")
            self.assertEqual(row["reading_value"], "0")

    def test_uses_newest_valid_reading_per_meter(self) -> None:
        cold_meter = {"meterId": "cold", "allocationUnit": "K"}
        hot_meter = {"meterId": "hot", "allocationUnit": "W"}
        responses = {
            "2026-07-01": [
                {
                    "meter": cold_meter,
                    "reading": {"value": 100, "readingDate": "2026-07-01"},
                },
                {
                    "meter": hot_meter,
                    "reading": {"value": 20, "readingDate": "2026-07-01"},
                },
            ],
            "2026-08-01": [
                {
                    "meter": cold_meter,
                    "reading": {"value": 110, "readingDate": "2026-08-01"},
                },
                {
                    "meter": hot_meter,
                    "reading": {"value": 25, "readingDate": "2026-08-15"},
                },
            ],
        }

        original_candidates = debug_client.build_date_candidates
        original_get_json = debug_client.api_get_json
        try:
            debug_client.build_date_candidates = lambda: [
                "2026-07-01",
                "2026-08-01",
            ]
            debug_client.api_get_json = lambda _session, _token, _path, params: (
                responses[params["startdate"]]
            )
            best_date, rows, _attempts = debug_client.pick_best_meter_payload(
                None, "token"
            )
        finally:
            debug_client.build_date_candidates = original_candidates
            debug_client.api_get_json = original_get_json

        values = {row["meter"]["meterId"]: row["reading"]["value"] for row in rows}
        self.assertEqual(best_date, "2026-08-01")
        self.assertEqual(values, {"cold": 110, "hot": 25})

    def test_newer_invalid_reading_does_not_replace_numeric_value(self) -> None:
        row = {
            "meter": {
                "meterId": "cold",
                "meterSequenceNo": "1",
                "meterNo": "100",
                "allocationUnit": "K",
            }
        }
        responses = {
            "2026-07-01": [{**row, "reading": {"value": "10,5"}}],
            "2026-08-01": [{**row, "reading": {"value": "invalid"}}],
        }

        original_candidates = debug_client.build_date_candidates
        original_get_json = debug_client.api_get_json
        try:
            debug_client.build_date_candidates = lambda: [
                "2026-07-01",
                "2026-08-01",
            ]
            debug_client.api_get_json = lambda _session, _token, _path, params: (
                responses[params["startdate"]]
            )
            _best_date, rows, _attempts = debug_client.pick_best_meter_payload(
                None, "token"
            )
        finally:
            debug_client.build_date_candidates = original_candidates
            debug_client.api_get_json = original_get_json

        self.assertEqual(rows[0]["reading"]["value"], "10,5")


class HistoryFallbackTests(unittest.TestCase):
    """Verify API payload normalization for replaced transmitters."""

    def test_missing_reading_uses_latest_valid_history_value(self) -> None:
        row = {
            "meter": {
                "meterId": "old",
                "meterSequenceNo": "1",
                "meterNo": "hot-water",
                "allocationUnit": "W",
            },
            "reading": {"value": None},
        }
        meter_key = api.BrunataOnlineClient._meter_history_key(row)

        api.BrunataOnlineClient._apply_history_fallbacks(
            [row],
            {
                meter_key: [
                    {"value": "12,5"},
                    {"value": "invalid"},
                    {"value": None},
                ]
            },
        )

        self.assertEqual(row["reading"]["value"], 12.5)
        self.assertIs(row["reading"]["historicalFallback"], True)

    def test_current_zero_is_not_replaced(self) -> None:
        row = {
            "meter": {"meterId": "current"},
            "reading": {"value": 0},
        }
        meter_key = api.BrunataOnlineClient._meter_history_key(row)

        api.BrunataOnlineClient._apply_history_fallbacks(
            [row], {meter_key: [{"value": 99}]}
        )

        self.assertEqual(row["reading"], {"value": 0})

    def test_boolean_is_not_a_valid_meter_value(self) -> None:
        self.assertIsNone(api._to_float(True))

    def test_non_finite_values_are_not_valid_meter_values(self) -> None:
        for value in (float("nan"), float("inf"), "-Infinity", "NaN"):
            with self.subTest(value=value):
                self.assertIsNone(api._to_float(value))


if __name__ == "__main__":
    unittest.main()
