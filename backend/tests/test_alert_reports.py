"""Alerts drawn from the reports: alignment, failing senders, anomalies and policy mismatches."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, dkim, failing, open_db, record, spf
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.alerts.reports import MAX_KEYED, report_conditions
from dmarc_dashboard.models import AppConfig, DnsCheck


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(tmp_path) as session:
        yield session


async def keys(db: AsyncSession, now) -> dict[str, object]:
    """The conditions that hold at ``now``, by key."""
    return {condition.key: condition for condition in await report_conditions(db, now)}


async def test_alignment_and_authentication_problems(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report(
        "example.com",
        failing("192.0.2.1", 4, spf("esp.example.net")),
        record("192.0.2.2", 2, dkim("example.com", "temperror"), dkim_eval="fail"),
        record("192.0.2.3", 3, dkim("example.com"), disposition="reject"),
        begin=DAY,
    )
    found = await keys(db, DAY + timedelta(days=2))

    unaligned = found["report:example.com:unaligned:example.com:esp.example.net"]
    assert unaligned.kind == "actionable"
    assert unaligned.title.startswith("example.com: 4 messages authenticated as esp.example.net")
    assert found["report:example.com:auth_error"].title.startswith("example.com: 2 messages met")
    assert found["report:example.com:aligned_blocked"].title.startswith(
        "example.com: 3 messages passed DMARC"
    )


async def test_problems_older_than_the_window_are_not_raised(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", failing("192.0.2.1", 4, spf("esp.example.net")), begin=DAY)
    assert await keys(db, DAY + timedelta(days=9)) == {}

    db.add(AppConfig(id=1, alert_thresholds={"alert_window_days": 10}))
    await db.flush()
    assert await keys(db, DAY + timedelta(days=9))


async def test_a_legitimate_sender_failing_is_raised(db: AsyncSession) -> None:
    build = Builder(db)
    await build.label("net:198.51.100.0/24", name="Billing", legitimate=True)
    await build.label("net:203.0.113.0/24", legitimate=None)
    await build.label("net:192.0.2.0/24", name="Newsletter", legitimate=True)
    await build.report(
        "example.com",
        failing("198.51.100.7", 6),
        failing("203.0.113.5", 2),
        record("192.0.2.9", 3, spf("example.com"), dkim_eval="fail"),
        begin=DAY,
    )
    found = await keys(db, DAY + timedelta(days=1))

    condition = found["sender:example.com:net:198.51.100.0/24:legitimate_failing"]
    assert condition.title.startswith("example.com: Billing: ")
    assert not any(key.startswith("sender:example.com:net:203.0.113") for key in found)
    assert not any(key.startswith("sender:example.com:net:192.0.2") for key in found)


async def test_a_spike_and_a_new_failing_range_are_raised(db: AsyncSession) -> None:
    build = Builder(db)
    for offset in range(10):
        await build.report(
            "example.com", failing("192.0.2.1", 1), begin=DAY + timedelta(days=offset)
        )
    await build.ip("203.0.113.9", country="NL", asn=64500, as_org="Example Transit")
    await build.report("example.com", failing("203.0.113.9", 60), begin=DAY + timedelta(days=10))
    found = await keys(db, DAY + timedelta(days=11, hours=6))

    day = (DAY + timedelta(days=10)).date().isoformat()
    spike = found[f"anomaly:example.com:spike:{day}"]
    assert spike.kind == "suspicious"
    assert "60 messages failed DMARC on 12 Mar 2026" in spike.title
    subnet = found["anomaly:example.com:new:subnet:203.0.113.0/24"]
    assert "the range 203.0.113.0/24" in subnet.title
    assert "network AS64500 (Example Transit)" in found["anomaly:example.com:new:asn:64500"].title
    assert "country NL" in found["anomaly:example.com:new:country:NL"].title


async def test_a_spike_without_a_failing_baseline_says_far_above(db: AsyncSession) -> None:
    build = Builder(db)
    for offset in range(10):
        await build.report(
            "example.com", record("192.0.2.1", 5), begin=DAY + timedelta(days=offset)
        )
    await build.report("example.com", failing("192.0.2.1", 60), begin=DAY + timedelta(days=10))
    found = await keys(db, DAY + timedelta(days=11))

    (spike,) = [c for k, c in found.items() if ":spike:" in k]
    assert "far above the usual 0 a day" in spike.title


def check(domain_id: int, at, record_text: str | None, changes=()) -> DnsCheck:
    """A DNS check that found ``record_text`` as the DMARC record."""
    return DnsCheck(
        domain_id=domain_id,
        checked_at=at,
        result={"domain": "example.com", "dmarc_record": record_text, "findings": []},
        changes=list(changes),
    )


async def test_a_policy_receivers_did_not_see_is_raised(db: AsyncSession) -> None:
    build = Builder(db)
    report = await build.report("example.com", record(), begin=DAY, p="none")
    db.add(check(report.domain_id, DAY - timedelta(days=5), "v=DMARC1; p=reject"))
    await db.flush()
    found = await keys(db, DAY + timedelta(days=1))

    condition = found["mismatch:example.com"]
    assert condition.title.startswith("example.com: google.com applied p=none instead of reject")


async def test_a_recent_change_gives_reporters_time_to_catch_up(db: AsyncSession) -> None:
    build = Builder(db)
    report = await build.report("example.com", record(), begin=DAY, p="none")
    changed = {"code": "dmarc_changed", "severity": "info", "message": "changed"}
    db.add(check(report.domain_id, DAY, "v=DMARC1; p=reject", [changed]))
    await db.flush()
    assert "mismatch:example.com" not in await keys(db, DAY + timedelta(days=1))


@pytest.mark.parametrize("record_text", [None, "not a dmarc record"])
async def test_without_a_readable_record_there_is_nothing_to_compare(
    db: AsyncSession, record_text: str | None
) -> None:
    build = Builder(db)
    report = await build.report("example.com", record(), begin=DAY, p="none")
    db.add(check(report.domain_id, DAY - timedelta(days=5), record_text))
    await db.flush()
    assert "mismatch:example.com" not in await keys(db, DAY + timedelta(days=1))


async def test_a_matching_policy_raises_nothing(db: AsyncSession) -> None:
    build = Builder(db)
    report = await build.report("example.com", record(), begin=DAY, p="reject")
    db.add(check(report.domain_id, DAY - timedelta(days=5), "v=DMARC1; p=reject"))
    await db.flush()
    assert await keys(db, DAY + timedelta(days=1)) == {}


async def test_forged_header_from_and_passing_domains_open_a_bounded_number_of_alerts(
    db: AsyncSession,
) -> None:
    build = Builder(db)
    forged = [
        failing(f"192.0.2.{n}", 100 - n, spf(f"esp{n}.example.net"), header_from=f"f{n}.example")
        for n in range(MAX_KEYED + 5)
    ]
    await build.report("example.com", *forged, begin=DAY)
    found = await keys(db, DAY + timedelta(days=1))

    unaligned = [key for key in found if ":unaligned:" in key]
    assert len(unaligned) == MAX_KEYED + 1
    # The busiest get their own alerts.
    assert "report:example.com:unaligned:f0.example:esp0.example.net" in found
    assert (
        f"report:example.com:unaligned:f{MAX_KEYED}.example:esp{MAX_KEYED}.example.net" not in found
    )
    others = found["report:example.com:unaligned:others"]
    rest = sum(100 - n for n in range(MAX_KEYED, MAX_KEYED + 5))
    assert others.details == {"pairs": 5, "messages": rest}
    assert others.title.startswith(f"example.com: {rest} more messages authenticated as 5 other")


async def test_exactly_the_cap_needs_no_summary(db: AsyncSession) -> None:
    build = Builder(db)
    forged = [failing(f"192.0.2.{n}", 10, spf(f"esp{n}.example.net")) for n in range(MAX_KEYED)]
    await build.report("example.com", *forged, begin=DAY)
    found = await keys(db, DAY + timedelta(days=1))

    assert len([key for key in found if ":unaligned:" in key]) == MAX_KEYED
    assert "report:example.com:unaligned:others" not in found


async def test_forged_failing_sources_open_a_bounded_number_of_alerts(db: AsyncSession) -> None:
    build = Builder(db)
    for offset in range(10):
        await build.report(
            "example.com", failing("192.0.2.1", 1), begin=DAY + timedelta(days=offset)
        )
    # Each range is a new subnet; the busiest ones are listed.
    sources = [failing(f"10.{n}.0.1", 50 - n) for n in range(MAX_KEYED + 3)]
    await build.report("example.com", *sources, begin=DAY + timedelta(days=10))
    found = await keys(db, DAY + timedelta(days=11, hours=6))

    new = [key for key in found if ":new:" in key]
    assert len(new) == MAX_KEYED + 1
    assert "anomaly:example.com:new:subnet:10.0.0.0/24" in found
    assert f"anomaly:example.com:new:subnet:10.{MAX_KEYED + 2}.0.0/24" not in found
    others = found["anomaly:example.com:new:others"]
    assert others.details == {
        "sources": 3,
        "messages": sum(50 - n for n in range(MAX_KEYED, MAX_KEYED + 3)),
    }
    assert others.kind == "suspicious"


async def test_an_ignored_domain_raises_nothing_from_its_reports(db: AsyncSession) -> None:
    build = Builder(db)
    report = await build.report(
        "example.com", failing("192.0.2.1", 4, spf("esp.example.net")), begin=DAY, p="none"
    )
    db.add(check(report.domain_id, DAY - timedelta(days=5), "v=DMARC1; p=reject"))
    assert await keys(db, DAY + timedelta(days=1))

    (await build.domain("example.com")).ignored = True
    await db.flush()
    assert await keys(db, DAY + timedelta(days=1)) == {}
