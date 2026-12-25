"""Daily series per domain, and anomalies against the trailing baseline."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from datetime import date, timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, failing, open_db, record
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope, Thresholds
from dmarc_dashboard.analysis.trends import Anomalies, DayPoint, anomalies, daily_series

#: The day the anomaly tests examine; the baseline is the fourteen days before it.
EXAMINED = DAY + timedelta(days=14)


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


def day(offset: int) -> date:
    """The calendar day ``offset`` days after :data:`DAY`."""
    return (DAY + timedelta(days=offset)).date()


async def build_series(db: AsyncSession) -> Builder:
    """Two domains' mail over three days, one of them without reports."""
    build = Builder(db)
    await build.report(
        "example.com",
        record(count=5),
        failing("192.0.2.1", 2, disposition="quarantine"),
        failing("192.0.2.2", 1, disposition="reject"),
        begin=DAY + timedelta(hours=6),
        end=DAY + timedelta(days=2),
    )
    await build.report("example.com", record(count=3), begin=DAY + timedelta(days=2))
    await build.report(
        "example.net", record(count=4, header_from="example.net"), begin=DAY + timedelta(days=1)
    )
    return build


async def test_empty_database(db: AsyncSession) -> None:
    assert await daily_series(db) == []
    assert await anomalies(db) == Anomalies(None, None, [], [])


async def test_daily_series_fills_missing_days(db: AsyncSession) -> None:
    await build_series(db)

    com, net = await daily_series(db)

    assert com.domain == "example.com"
    assert com.days == [
        DayPoint(day(0), 8, 5, 3, 2, 1),
        DayPoint(day(1), 0, 0, 0, 0, 0),
        DayPoint(day(2), 3, 3, 0, 0, 0),
    ]
    assert [(p.day, p.messages) for p in net.days] == [(day(0), 0), (day(1), 4), (day(2), 0)]
    asdict(com)


async def test_daily_series_follows_the_scope(db: AsyncSession) -> None:
    build = await build_series(db)
    com = await build.domain("example.com")

    (series,) = await daily_series(
        db, Scope([com.id], since=DAY - timedelta(days=1), until=DAY + timedelta(days=4))
    )

    assert [p.day for p in series.days] == [day(-1), day(0), day(1), day(2), day(3)]


async def build_anomalies(db: AsyncSession) -> Builder:
    """A baseline and an examined day with a spike and new sources."""
    build = Builder(db)
    await build.ip("192.0.2.5", country="NL", asn=64500, as_org="Example Hosting")
    await build.ip("203.0.113.8", country="BR", asn=64501, as_org="Example Transit")
    await build.report("example.com", record(count=50), failing("192.0.2.5", 28), begin=DAY)
    await build.report(
        "example.com",
        failing("192.0.2.5", 10),
        failing("203.0.113.8", 30),
        failing("198.51.100.3", 2),
        record(count=40),
        begin=EXAMINED,
    )
    await build.report(
        "example.net", failing("192.0.2.9", 100, header_from="example.net"), begin=EXAMINED
    )
    await build.report(
        "example.org", record(count=10, header_from="example.org"), begin=DAY + timedelta(days=3)
    )
    await build.report(
        "example.org",
        failing("192.0.2.77", 25, header_from="example.org"),
        begin=EXAMINED + timedelta(hours=1),
    )
    await build.report("example.com", failing("192.0.2.200", 99), begin=DAY - timedelta(days=1))
    return build


async def test_spikes_and_new_sources(db: AsyncSession) -> None:
    await build_anomalies(db)

    found = await anomalies(db)

    assert (found.day, found.baseline_start) == (EXAMINED.date(), DAY.date())
    assert [(s.domain, s.fail, s.baseline_mean, s.factor) for s in found.spikes] == [
        ("example.com", 42, 2.0, 21.0),
        ("example.org", 25, 0.0, None),
    ]
    assert [(n.domain, n.kind, n.value, n.label, n.messages) for n in found.new_sources] == [
        ("example.com", "asn", "64501", "Example Transit", 30),
        ("example.com", "country", "BR", None, 30),
        ("example.com", "subnet", "203.0.113.0/24", None, 30),
        ("example.org", "subnet", "192.0.2.0/24", None, 25),
    ]
    asdict(found)


async def test_anomaly_thresholds(db: AsyncSession) -> None:
    await build_anomalies(db)

    quiet = await anomalies(
        db, thresholds=Thresholds(spike_factor=25, spike_min_messages=30, min_messages=31)
    )

    assert quiet.spikes == []
    assert quiet.new_sources == []


async def test_anomalies_for_a_chosen_day_and_domain(db: AsyncSession) -> None:
    build = await build_anomalies(db)
    org = await build.domain("example.org")

    found = await anomalies(db, domain_ids=[org.id], day=EXAMINED.date())
    earlier = await anomalies(db, domain_ids=[org.id])
    nothing = await anomalies(db, day=DAY.date() + timedelta(days=1))

    assert [s.domain for s in found.spikes] == ["example.org"]
    assert earlier == found
    assert nothing.spikes == []
    assert nothing.new_sources == []
