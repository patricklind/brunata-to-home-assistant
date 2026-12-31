"""Estimate heating energy from Brunata radiator allocation units."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .number import parse_finite_number

# Match Home Assistant's total_increasing rule: smaller drops are corrections,
# larger drops mean that the meter started counting again.
_RESET_RATIO = 0.9


def parse_kwh_per_unit(value: Any) -> float | None:
    """Return a usable conversion factor, or None when it is not configured."""
    factor = parse_finite_number(value)
    return float(factor) if factor is not None and factor > 0 else None


@dataclass
class HeatingEnergyEstimate:
    """Accumulate kWh so a new factor only applies to later consumption."""

    energy: float | None = None
    last_units: float | None = None

    @classmethod
    def from_dict(cls, data: Any) -> HeatingEnergyEstimate:
        """Restore a saved estimate, or start over if it is incomplete."""
        source = data if isinstance(data, dict) else {}
        energy = parse_finite_number(source.get("energy"))
        last_units = parse_finite_number(source.get("last_units"))
        if energy is None or last_units is None:
            return cls()
        return cls(energy=energy, last_units=last_units)

    def as_dict(self) -> dict[str, float | None]:
        """Return the state that must survive a restart."""
        return {"energy": self.energy, "last_units": self.last_units}

    def update(self, units: float | None, kwh_per_unit: float) -> None:
        """Add the consumption since the previous reading."""
        if units is None or units < 0:
            return
        if self.energy is None or self.last_units is None:
            self.energy = units * kwh_per_unit
        elif units >= self.last_units:
            self.energy += (units - self.last_units) * kwh_per_unit
        elif units < self.last_units * _RESET_RATIO:
            self.energy += units * kwh_per_unit
        else:
            return
        self.last_units = units
