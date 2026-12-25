"""The numbers that decide when something is worth an alert, with their defaults.

People override them on the settings page; ``AppConfig.alert_thresholds`` keeps only the
overrides, so a default that changes in a later version reaches everyone who left it alone.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Threshold:
    """One setting: its name, what it means, its default and the values it may take."""

    name: str
    label: str
    default: float
    minimum: float
    maximum: float
    #: Whether only whole numbers make sense.
    integer: bool = True


THRESHOLDS: tuple[Threshold, ...] = (
    Threshold(
        "warn_rate",
        "DMARC fail rate, in percent, at which a domain's failures are called elevated",
        40,
        0,
        100,
    ),
    Threshold(
        "min_messages",
        "Messages a new failing source must send before it raises an alert",
        5,
        1,
        100_000,
    ),
    Threshold(
        "spike_factor",
        "How many times its usual daily volume failing mail must reach to count as a spike",
        3,
        1.5,
        100,
        integer=False,
    ),
    Threshold(
        "spike_min_messages",
        "Failing messages in a day below which no spike is raised",
        20,
        1,
        1_000_000,
    ),
    Threshold(
        "baseline_days", "Days of history new sources and spikes are compared with", 14, 3, 90
    ),
    Threshold("readiness_days", "Days of traffic enforcement readiness is judged on", 30, 7, 365),
    Threshold(
        "alert_window_days", "Days of reports alignment problems are looked for in", 7, 1, 60
    ),
    Threshold("no_report_days", "Days without any report for a domain before an alert", 3, 1, 60),
    Threshold("fetch_failures", "Failed fetches in a row before an alert", 3, 1, 100),
)

_BY_NAME = {threshold.name: threshold for threshold in THRESHOLDS}


def validate_overrides(overrides: Mapping[str, float]) -> dict[str, float]:
    """The overrides worth keeping: known names, in range, without those equal to the default.

    Raises :class:`ValueError` naming the first unknown or out-of-range setting.
    """
    kept: dict[str, float] = {}
    for name, value in overrides.items():
        threshold = _BY_NAME.get(name)
        if threshold is None:
            raise ValueError(f"unknown threshold {name!r}")
        if not threshold.minimum <= value <= threshold.maximum:
            raise ValueError(
                f"{name} must be between {threshold.minimum:g} and {threshold.maximum:g}"
            )
        if threshold.integer and value != int(value):
            raise ValueError(f"{name} must be a whole number")
        if value != threshold.default:
            kept[name] = int(value) if threshold.integer else float(value)
    return kept


def resolve(overrides: Mapping[str, Any]) -> dict[str, float]:
    """Every threshold's value: the override where one is kept and valid, else the default.

    A stored override that is no longer valid (a name since removed, a range since narrowed)
    falls back to the default rather than failing.
    """
    values: dict[str, float] = {}
    for threshold in THRESHOLDS:
        value = overrides.get(threshold.name, threshold.default)
        if not isinstance(value, int | float) or not (
            threshold.minimum <= value <= threshold.maximum
        ):
            value = threshold.default
        values[threshold.name] = value
    return values


def describe_thresholds(overrides: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Each threshold for the settings page: what it is, its value in force and its bounds."""
    values = resolve(overrides)
    return [
        {
            "name": t.name,
            "label": t.label,
            "value": values[t.name],
            "default": t.default,
            "minimum": t.minimum,
            "maximum": t.maximum,
            "integer": t.integer,
        }
        for t in THRESHOLDS
    ]
