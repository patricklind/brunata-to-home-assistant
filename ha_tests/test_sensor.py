"""Prevent incomplete cumulative totals from corrupting energy statistics."""

from datetime import date, timedelta

from custom_components.brunata_online.sensor import (
    _history_window_stats,
    _sum_current_values,
    _sum_window_deltas,
)


def test_short_history_does_not_become_a_full_month():
    today = date.today()
    points = [
        {"date": (today - timedelta(days=2)).isoformat(), "value": 10},
        {"date": today.isoformat(), "value": 12},
    ]
    assert _history_window_stats(points, 30) is None


def test_reset_inside_a_window_invalidates_consumption():
    today = date.today()
    points = [
        {"date": (today - timedelta(days=7)).isoformat(), "value": 100},
        {"date": (today - timedelta(days=3)).isoformat(), "value": 1},
        {"date": today.isoformat(), "value": 120},
    ]
    assert _history_window_stats(points, 7) is None


def test_window_total_requires_history_for_every_active_meter():
    today = date.today()
    rows = [{"meter": {"meterId": name}} for name in ("one", "two")]
    history = {
        "one|||": [
            {"date": (today - timedelta(days=7)).isoformat(), "value": 10},
            {"date": today.isoformat(), "value": 13},
        ]
    }
    assert _sum_window_deltas({"meter_history_30d": history}, rows, 7) is None
    rows[1]["meter"]["dismountedDate"] = (today - timedelta(days=90)).isoformat()
    assert _sum_window_deltas({"meter_history_30d": history}, rows, 7) == 3


def test_cumulative_total_requires_all_meters_or_their_history() -> None:
    rows = [
        {"meter": {"meterId": "one"}, "reading": {"value": 100}},
        {"meter": {"meterId": "two"}, "reading": {"value": None}},
    ]
    assert _sum_current_values({}, rows) is None
    assert (
        _sum_current_values({"meter_history_30d": {"two|||": [{"value": 25}]}}, rows)
        == 125
    )
    rows[1]["reading"]["value"] = 26
    assert _sum_current_values({}, rows) == 126


def test_zero_is_a_valid_cumulative_value() -> None:
    assert _sum_current_values({}, [{"reading": {"value": 0}}]) == 0
