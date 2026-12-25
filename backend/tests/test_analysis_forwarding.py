"""Failing mail told apart into forwarding, misconfiguration and spoofing."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from pathlib import Path

import pytest
from analysis_helpers import Builder, dkim, failing, identify, open_db, record, spf
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope, Thresholds
from dmarc_dashboard.analysis.forwarding import CATEGORIES, forwarding_report


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


async def build_failures(db: AsyncSession) -> Builder:
    """One failing record per category, and a passing one."""
    build = Builder(db)
    await build.ip("198.51.100.1", ptr="fwd.lists.example.org")
    await build.report(
        "example.com",
        record("192.0.2.200", 10),
        failing("192.0.2.1", 3, reasons=("forwarded",)),
        failing("192.0.2.2", 2, reasons=("local_policy", "mailing_list")),
        failing("192.0.2.3", 1, reasons=("trusted_forwarder",)),
        failing("192.0.2.4", 1, reasons=("local_policy",)),
        failing("198.51.100.1", 4),
        failing(
            "198.51.100.2",
            5,
            dkim("example.com", "fail"),
            dkim("lists.example.org"),
            spf("lists.example.org"),
        ),
        failing("203.0.113.5", 6, dkim("esp.example.net"), reasons=("sampled_out",)),
        failing("203.0.113.6", 7, dkim("", "fail"), dkim("example.net", "fail")),
    )
    await build.report("example.net", failing("192.0.2.99", 1, header_from="example.net"))
    return build


async def test_empty_database(db: AsyncSession) -> None:
    report = await forwarding_report(db, identify=identify)

    assert report.failing_messages == 0
    assert [c.messages for c in report.categories] == [0] * len(CATEGORIES)
    assert report.domains == []
    assert report.sources == []


async def test_categories(db: AsyncSession) -> None:
    await build_failures(db)

    report = await forwarding_report(db, identify=identify)

    assert (report.failing_messages, report.forwarded_messages) == (30, 16)
    assert [
        (c.category, c.forwarding, c.messages, c.records, c.sources) for c in report.categories
    ] == [
        ("forwarded", True, 3, 1, 1),
        ("mailing_list", True, 2, 1, 1),
        ("trusted_forwarder", True, 1, 1, 1),
        ("local_policy", True, 1, 1, 1),
        ("known_forwarder", True, 4, 1, 1),
        ("dkim_broken", True, 5, 1, 1),
        ("unaligned", False, 6, 1, 1),
        ("spoofing", False, 8, 2, 2),
    ]
    assert [
        (d.domain, d.failing, d.forwarded, d.unaligned, d.spoofing) for d in report.domains
    ] == [
        ("example.com", 29, 16, 6, 7),
        ("example.net", 1, 0, 0, 1),
    ]
    asdict(report)


async def test_busiest_forwarding_sources(db: AsyncSession) -> None:
    await build_failures(db)

    report = await forwarding_report(db, thresholds=Thresholds(top_n=3), identify=identify)

    assert [
        (s.source_ip, s.sender_key, s.sender_name, s.category, s.messages) for s in report.sources
    ] == [
        ("198.51.100.2", "lists.example.org", "lists.example.org", "dkim_broken", 5),
        ("198.51.100.1", "fwd.lists.example.org", "fwd.lists.example.org", "known_forwarder", 4),
        ("192.0.2.1", "ip:192.0.2.1", "192.0.2.1", "forwarded", 3),
    ]
    assert report.sources[0].domain == "example.com"


async def test_scope(db: AsyncSession) -> None:
    build = await build_failures(db)
    net = await build.domain("example.net")

    report = await forwarding_report(db, Scope(domain_ids=[net.id]), identify=identify)

    assert report.failing_messages == 1


async def test_default_identification(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", failing("192.0.2.1", 2))

    report = await forwarding_report(db)

    assert report.categories[-1].messages == 2
