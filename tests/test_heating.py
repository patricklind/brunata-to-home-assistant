"""Regression tests for the estimated heating energy total."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).parents[1] / "custom_components" / "brunata_online"
package = types.ModuleType("brunata_heating_test")
package.__path__ = [str(ROOT)]
sys.modules["brunata_heating_test"] = package
spec = importlib.util.spec_from_file_location(
    "brunata_heating_test.heating", ROOT / "heating.py"
)
heating = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = heating
spec.loader.exec_module(heating)


class HeatingEnergyEstimateTests(unittest.TestCase):
    """Keep the kWh total valid for long-term statistics."""

    def test_factor_must_be_a_positive_number(self):
        for value in (None, "", 0, -1, True, "abc", float("nan")):
            self.assertIsNone(heating.parse_kwh_per_unit(value))
        self.assertEqual(heating.parse_kwh_per_unit("1,5"), 1.5)

    def test_new_factor_only_applies_to_later_consumption(self):
        estimate = heating.HeatingEnergyEstimate()
        estimate.update(100, 2)
        self.assertEqual(estimate.energy, 200)
        estimate = heating.HeatingEnergyEstimate.from_dict(estimate.as_dict())
        estimate.update(100, 3)
        self.assertEqual(estimate.energy, 200)
        estimate.update(110, 3)
        self.assertEqual(estimate.energy, 230)

    def test_reset_continues_the_total(self):
        estimate = heating.HeatingEnergyEstimate(energy=200, last_units=100)
        estimate.update(5, 2)
        self.assertEqual(estimate.energy, 210)

    def test_missing_and_slightly_lower_readings_do_not_add_energy(self):
        estimate = heating.HeatingEnergyEstimate(energy=200, last_units=100)
        estimate.update(None, 2)
        estimate.update(99, 2)
        estimate.update(100, 2)
        self.assertEqual(estimate.energy, 200)

    def test_incomplete_saved_state_starts_over(self):
        for data in (None, {}, {"energy": 5}, {"energy": "x", "last_units": 1}):
            restored = heating.HeatingEnergyEstimate.from_dict(data)
            self.assertIsNone(restored.energy)
            self.assertIsNone(restored.last_units)


if __name__ == "__main__":
    unittest.main()
