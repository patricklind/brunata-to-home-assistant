"""Constants for Brunata Online integration."""

from __future__ import annotations

from datetime import timedelta

from homeassistant.const import Platform

DOMAIN = "brunata_online"
PLATFORMS: list[Platform] = [Platform.SENSOR]

CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_KWH_PER_UNIT = "kwh_per_unit"

SCAN_INTERVAL = timedelta(hours=1)
