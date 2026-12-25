"""The policy reporters saw against the policy DNS publishes."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, open_db
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope
from dmarc_dashboard.analysis.common import Policy
from dmarc_dashboard.analysis.mismatch import Difference, policy_mismatches


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


async def test_reported_against_published(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", org="yahoo.com", p="none")
    await build.report("example.com", begin=DAY + timedelta(days=1), p="quarantine", pct=50)
    net = await build.report("example.net", p="reject")
    quiet = await build.domain("example.org")
    com = await build.domain("example.com")

    found = await policy_mismatches(
        db,
        {
            com.id: {"p": "reject", "pct": "50", "adkim": None},
            net.domain_id: {"p": "reject", "sp": "reject"},
            quiet.id: {"p": "reject"},
        },
    )

    first, second, third = found
    assert first.domain == "example.com"
    assert first.reported == Policy("quarantine", "quarantine", "quarantine", 50, "r", "r")
    assert (first.reported_at, first.reporter) == (DAY + timedelta(days=1), "google.com")
    assert first.published == Policy("reject", "reject", "reject", 50, "r", "r")
    assert first.differences == [
        Difference("p", "quarantine", "reject"),
        Difference("sp", "quarantine", "reject"),
        Difference("np", "quarantine", "reject"),
    ]
    assert first.mismatch is True
    assert first.stale_reporters == ["google.com", "yahoo.com"]
    assert (second.domain, second.mismatch, second.differences, second.stale_reporters) == (
        "example.net",
        False,
        [],
        [],
    )
    assert (third.domain, third.reported, third.reported_at, third.reporter) == (
        "example.org",
        None,
        None,
        None,
    )
    assert third.mismatch is False
    asdict(first)


async def test_nothing_published_and_scope(db: AsyncSession) -> None:
    build = Builder(db)
    com = await build.report("example.com", p="none")
    await build.report("example.com", begin=DAY + timedelta(days=1), p="reject")

    (unpublished,) = await policy_mismatches(db, {com.domain_id: None})
    (early,) = await policy_mismatches(
        db, {com.domain_id: {"p": "reject"}}, Scope(until=DAY + timedelta(hours=1))
    )

    assert unpublished.published is None
    assert unpublished.reported is not None and unpublished.reported.p == "reject"
    assert unpublished.mismatch is False
    assert early.reported is not None and early.reported.p == "none"
    assert early.mismatch is True


async def test_no_domains(db: AsyncSession) -> None:
    assert await policy_mismatches(db, {}) == []
