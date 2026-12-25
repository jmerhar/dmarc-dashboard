"""Daily series per domain, and what is unusual about a day against the days before it.

A report belongs to the UTC day its period begins on, even when it spans more than a day: the
reports most receivers send cover one day, and splitting the rest by guesswork would invent a
precision the counts do not have.

The anomalies compare one day with a trailing baseline of ``Thresholds.baseline_days`` days
before it. A domain with no records in the baseline is skipped, so the first reports after
setup, or after a domain starts sending, do not all read as new.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import IpInfo, Report
from .common import Row, Scope, Thresholds, load_ip_info, load_records, subnet_of


@dataclass(frozen=True)
class DayPoint:
    """One domain's mail on one day."""

    day: date
    messages: int
    aligned_pass: int
    fail: int
    quarantine: int
    reject: int


@dataclass(frozen=True)
class DomainSeries:
    """One domain's mail per day, every day of the range present."""

    domain_id: int
    domain: str
    days: list[DayPoint]


@dataclass(frozen=True)
class FailSpike:
    """A day whose failing volume stands well above the baseline."""

    domain_id: int
    domain: str
    fail: int
    #: The baseline's mean failing messages per day.
    baseline_mean: float
    #: ``fail`` over ``baseline_mean``; None when the baseline had no failures.
    factor: float | None


@dataclass(frozen=True)
class NewSource:
    """A failing source range, network or country the baseline never saw failing."""

    domain_id: int
    domain: str
    #: ``subnet``, ``asn`` or ``country``.
    kind: str
    value: str
    #: The network's name for an ASN, None otherwise.
    label: str | None
    messages: int


@dataclass(frozen=True)
class Anomalies:
    """What stood out on ``day``; ``day`` is None when there were no reports."""

    day: date | None
    baseline_start: date | None
    spikes: list[FailSpike]
    new_sources: list[NewSource]


def _day(moment: datetime) -> date:
    """The UTC day of ``moment``."""
    return moment.astimezone(UTC).date()


def _start(day: date) -> datetime:
    """The first moment of the UTC day ``day``."""
    return datetime.combine(day, time(), UTC)


def build_series(rows: Sequence[Row], first: date | None, last: date | None) -> list[DomainSeries]:
    """The series per domain, from ``first`` to ``last``; each defaults to the data's own end."""
    points: dict[int, dict[date, list[int]]] = defaultdict(dict)
    names: dict[int, str] = {}
    for row in rows:
        names[row.domain_id] = row.domain
        point = points[row.domain_id].setdefault(_day(row.begin), [0, 0, 0, 0])
        point[0] += row.count
        if row.aligned:
            point[1] += row.count
        if row.disposition == "quarantine":
            point[2] += row.count
        elif row.disposition == "reject":
            point[3] += row.count
    if not rows:
        return []
    start = first or min(day for days in points.values() for day in days)
    end = last or max(day for days in points.values() for day in days)
    result = []
    for domain_id in sorted(names, key=lambda item: names[item]):
        days = []
        day = start
        while day <= end:
            messages, passed, quarantined, rejected = points[domain_id].get(day, [0, 0, 0, 0])
            days.append(DayPoint(day, messages, passed, messages - passed, quarantined, rejected))
            day += timedelta(days=1)
        result.append(DomainSeries(domain_id, names[domain_id], days))
    return result


async def daily_series(db: AsyncSession, scope: Scope | None = None) -> list[DomainSeries]:
    """Each domain's mail per day in ``scope``, by domain name.

    The days run from the scope's ``since`` to the day before its ``until`` where it has them,
    and otherwise from the first to the last day with mail.
    """
    scope = scope or Scope()
    rows = await load_records(db, scope)
    first = _day(scope.since) if scope.since else None
    last = _day(scope.until - timedelta(microseconds=1)) if scope.until else None
    return build_series(rows, first, last)


def _sources(row: Row, info: IpInfo | None, thresholds: Thresholds) -> list[tuple[str, str]]:
    """The (kind, value) pairs a failing record's source is known by."""
    found = [("subnet", subnet_of(row.source_ip, thresholds.ipv4_prefix, thresholds.ipv6_prefix))]
    if info is not None and info.asn is not None:
        found.append(("asn", str(info.asn)))
    if info is not None and info.country:
        found.append(("country", info.country))
    return found


def build_anomalies(
    rows: Sequence[Row],
    ip_info: Mapping[str, IpInfo],
    day: date,
    thresholds: Thresholds,
) -> Anomalies:
    """The anomalies on ``day`` from the rows of that day and its baseline."""
    baseline_start = day - timedelta(days=thresholds.baseline_days)
    names: dict[int, str] = {}
    in_baseline: set[int] = set()
    fail_today: Counter[int] = Counter()
    fail_before: Counter[int] = Counter()
    seen_before: set[tuple[int, str, str]] = set()
    new: Counter[tuple[int, str, str]] = Counter()
    labels: dict[str, str | None] = {}
    for row in rows:
        names[row.domain_id] = row.domain
        today = _day(row.begin) == day
        if not today:
            in_baseline.add(row.domain_id)
        if row.aligned:
            continue
        info = ip_info.get(row.source_ip)
        if info is not None and info.asn is not None:
            labels[str(info.asn)] = info.as_org
        for kind, value in _sources(row, info, thresholds):
            if today:
                new[(row.domain_id, kind, value)] += row.count
            else:
                seen_before.add((row.domain_id, kind, value))
        if today:
            fail_today[row.domain_id] += row.count
        else:
            fail_before[row.domain_id] += row.count
    spikes = []
    for domain_id, fail in fail_today.items():
        if domain_id not in in_baseline:
            continue
        mean = fail_before[domain_id] / max(thresholds.baseline_days, 1)
        if fail >= thresholds.spike_min_messages and fail >= thresholds.spike_factor * mean:
            spikes.append(
                FailSpike(domain_id, names[domain_id], fail, mean, fail / mean if mean else None)
            )
    sources = [
        NewSource(
            domain_id=domain_id,
            domain=names[domain_id],
            kind=kind,
            value=value,
            label=labels.get(value) if kind == "asn" else None,
            messages=count,
        )
        for (domain_id, kind, value), count in new.items()
        if domain_id in in_baseline
        and (domain_id, kind, value) not in seen_before
        and count >= thresholds.min_messages
    ]
    return Anomalies(
        day=day,
        baseline_start=baseline_start,
        spikes=sorted(spikes, key=lambda item: (-item.fail, item.domain)),
        new_sources=sorted(
            sources, key=lambda item: (item.domain, item.kind, -item.messages, item.value)
        ),
    )


async def anomalies(
    db: AsyncSession,
    domain_ids: list[int] | None = None,
    day: date | None = None,
    thresholds: Thresholds | None = None,
) -> Anomalies:
    """What stood out on ``day``, by default the day the latest report begins on."""
    thresholds = thresholds or Thresholds()
    if day is None:
        query = select(Report.begin).order_by(Report.begin.desc()).limit(1)
        if domain_ids is not None:
            query = query.where(Report.domain_id.in_(domain_ids))
        latest = (await db.execute(query)).scalar_one_or_none()
        if latest is None:
            return Anomalies(None, None, [], [])
        day = _day(latest)
    since = _start(day - timedelta(days=thresholds.baseline_days))
    rows = await load_records(db, Scope(domain_ids, since, _start(day + timedelta(days=1))))
    ip_info = await load_ip_info(db, (row.source_ip for row in rows if not row.aligned))
    return build_anomalies(rows, ip_info, day, thresholds)
