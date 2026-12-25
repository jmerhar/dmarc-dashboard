"""Alert thresholds: overrides kept only where they differ, and stale ones ignored."""

import pytest

from dmarc_dashboard.thresholds import THRESHOLDS, describe_thresholds, resolve, validate_overrides


def test_overrides_equal_to_the_default_are_dropped() -> None:
    assert validate_overrides({"warn_rate": 40, "no_report_days": 7.0, "spike_factor": 2.5}) == {
        "no_report_days": 7,
        "spike_factor": 2.5,
    }


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"nope": 1}, "unknown threshold 'nope'"),
        ({"warn_rate": 101}, "warn_rate must be between 0 and 100"),
        ({"no_report_days": 0}, "no_report_days must be between 1 and 60"),
        ({"no_report_days": 2.5}, "no_report_days must be a whole number"),
    ],
)
def test_bad_overrides_are_refused(overrides: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        validate_overrides(overrides)


def test_stale_or_odd_stored_values_fall_back_to_the_default() -> None:
    values = resolve({"warn_rate": 500, "min_messages": "many", "gone": 3, "fetch_failures": 5})
    assert values["warn_rate"] == 40
    assert values["min_messages"] == 5
    assert values["fetch_failures"] == 5
    assert "gone" not in values
    assert set(values) == {t.name for t in THRESHOLDS}


def test_each_threshold_is_described_with_its_default() -> None:
    rows = describe_thresholds({"baseline_days": 21})
    baseline = next(row for row in rows if row["name"] == "baseline_days")
    assert baseline == {
        "name": "baseline_days",
        "label": baseline["label"],
        "value": 21,
        "default": 14,
        "minimum": 3,
        "maximum": 90,
        "integer": True,
    }
