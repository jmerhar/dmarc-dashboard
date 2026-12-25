"""Reporter coverage, subdomain traffic and the DKIM selector inventory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from datetime import date, timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, dkim, failing, identify, open_db, record, spf
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope, Thresholds
from dmarc_dashboard.analysis.coverage import (
    Gap,
    ReportOverlap,
    dkim_selectors,
    reporter_coverage,
    subdomain_traffic,
)


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


def day(offset: int) -> date:
    """The calendar day ``offset`` days after :data:`DAY`."""
    return (DAY + timedelta(days=offset)).date()


async def build_reporters(db: AsyncSession) -> Builder:
    """A daily reporter with a gap, a duplicate and an overlap; two that report weekly."""
    build = Builder(db)
    await build.report("example.com", record(count=5), report_id="g1")
    await build.report(
        "example.com", record(count=3), begin=DAY + timedelta(days=1), report_id="g2"
    )
    await build.report(
        "example.com", record(count=3), begin=DAY + timedelta(days=1), report_id="g2-again"
    )
    await build.report("example.com", begin=DAY + timedelta(days=3), report_id="g4")
    await build.report(
        "example.com",
        record(count=1),
        begin=DAY + timedelta(days=3, hours=12),
        end=DAY + timedelta(days=4, hours=12),
        report_id="g5",
    )
    for offset in (0, 7):
        await build.report(
            "example.com",
            record(count=10),
            org="yahoo.com",
            begin=DAY + timedelta(days=offset),
            end=DAY + timedelta(days=offset + 7),
        )
    for offset in (0, 7, 14):
        await build.report(
            "example.net",
            org="weekly.example",
            begin=DAY + timedelta(days=offset),
            end=DAY + timedelta(days=offset + 7),
        )
    return build


async def test_empty_database(db: AsyncSession) -> None:
    assert await reporter_coverage(db) == []
    assert await subdomain_traffic(db) == []
    assert await dkim_selectors(db, identify=identify) == []


async def test_reporter_coverage(db: AsyncSession) -> None:
    await build_reporters(db)

    com, net = await reporter_coverage(db)

    assert com.domain == "example.com"
    yahoo, google = com.reporters
    assert (google.org_name, google.reports, google.messages, google.daily) == (
        "google.com",
        5,
        12,
        True,
    )
    assert (google.first_begin, google.last_begin) == (DAY, DAY + timedelta(days=3, hours=12))
    assert google.last_end == DAY + timedelta(days=4, hours=12)
    assert (google.regularity, google.gaps) == (0.8, [Gap(day(2), day(2), 1)])
    assert google.overlaps == [
        ReportOverlap(
            "g2", "g2-again", DAY + timedelta(days=1), DAY + timedelta(days=2, seconds=-1), True
        ),
        ReportOverlap(
            "g4",
            "g5",
            DAY + timedelta(days=3, hours=12),
            DAY + timedelta(days=4, seconds=-1),
            False,
        ),
    ]
    assert (yahoo.org_name, yahoo.messages, yahoo.daily, yahoo.gaps, yahoo.overlaps) == (
        "yahoo.com",
        20,
        False,
        [],
        [],
    )
    (weekly,) = net.reporters
    assert (weekly.reports, weekly.messages, weekly.daily) == (3, 0, False)
    asdict(com)


async def test_gaps_are_runs_of_missing_days_latest_first(db: AsyncSession) -> None:
    build = Builder(db)
    for offset in (*range(9), 11, 12, 15, 16):
        await build.report("example.com", begin=DAY + timedelta(days=offset))
    for offset in (0, 5):
        await build.report(
            "example.net", org="sometimes.example", begin=DAY + timedelta(days=offset)
        )

    com, net = await reporter_coverage(db)

    (regular,) = com.reporters
    assert regular.regularity == 0.765
    assert regular.gaps == []
    for offset in (9, 10):
        await build.report("example.com", begin=DAY + timedelta(days=offset))
    (regular,) = (await reporter_coverage(db))[0].reporters
    assert regular.gaps == [Gap(day(13), day(14), 2)]
    (sometimes,) = net.reporters
    assert (sometimes.regularity, sometimes.gaps) == (0.333, [])


async def test_reporter_coverage_thresholds_and_scope(db: AsyncSession) -> None:
    build = await build_reporters(db)
    net = await build.domain("example.net")

    strict = await reporter_coverage(db, thresholds=Thresholds(daily_min_reports=6))
    scoped = await reporter_coverage(db, Scope(domain_ids=[net.id]))

    assert strict[0].reporters[1].daily is False
    assert [item.domain for item in scoped] == ["example.net"]


async def test_subdomain_traffic(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report(
        "example.com",
        record("192.0.2.1", 3, header_from="news.example.com"),
        failing("192.0.2.2", 1, header_from="news.example.com"),
        failing("192.0.2.3", 2, header_from="shop.example.com"),
        record("192.0.2.4", 9),
        record("192.0.2.5", 9, header_from=None),
        record("192.0.2.6", 9, header_from="example.net"),
        p="reject",
        sp="quarantine",
    )
    await build.report("example.net", record(header_from="example.net"))

    found = await subdomain_traffic(db)

    assert [
        (s.domain, s.header_from, s.messages, s.aligned_pass, s.pass_rate, s.sp, s.np)
        for s in found
    ] == [
        ("example.com", "news.example.com", 4, 3, 0.75, "quarantine", "quarantine"),
        ("example.com", "shop.example.com", 2, 0, 0.0, "quarantine", "quarantine"),
    ]


async def test_dkim_selectors(db: AsyncSession) -> None:
    build = Builder(db)
    await build.ip("192.0.2.1", ptr="a.esp.example.net")
    await build.ip("192.0.2.2", ptr="b.esp.example.net")
    await build.report(
        "example.com",
        record(
            "192.0.2.1", 4, dkim("example.com", selector="s1"), dkim("example.com", selector="s1")
        ),
        record("192.0.2.2", 6, dkim("example.com", selector="s1"), spf("example.com")),
        failing("192.0.2.3", 2, dkim("example.com", "fail", selector="s1"), dkim("", "pass")),
        record("192.0.2.4", 1, dkim("example.com", selector=None)),
    )
    await build.report(
        "example.com",
        record("192.0.2.2", 1, dkim("example.com", selector="s1")),
        begin=DAY + timedelta(days=1),
    )

    found = await dkim_selectors(db, identify=identify)

    assert [
        (s.domain, s.selector, s.signing_domain, s.messages, s.passed, s.senders) for s in found
    ] == [
        (
            "example.com",
            "s1",
            "example.com",
            13,
            11,
            ["b.esp.example.net", "a.esp.example.net", "192.0.2.3"],
        ),
        ("example.com", None, "example.com", 1, 1, ["example.com"]),
    ]
    assert (found[0].first_seen, found[0].last_seen) == (
        DAY,
        DAY + timedelta(days=2, seconds=-1),
    )


async def test_dkim_selectors_default_identification(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", record("192.0.2.1", 1, dkim("example.com")))

    (found,) = await dkim_selectors(db)

    assert found.senders
