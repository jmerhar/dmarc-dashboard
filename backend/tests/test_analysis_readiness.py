"""Enforcement readiness: legitimate mail's pass rate, what each step would cost, the verdict."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, dkim, failing, identify, open_db, record, spf
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope, Thresholds
from dmarc_dashboard.analysis.readiness import enforcement_readiness

NOW = DAY + timedelta(days=10)


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


async def build_domains(db: AsyncSession) -> Builder:
    """Five domains, one for each verdict and reason."""
    build = Builder(db)
    await build.ip("198.51.100.7", ptr="mx.esp.example.net")
    await build.ip("198.51.100.8", ptr="relay.example.net")
    await build.ip("203.0.113.10", ptr="bad.example.net")
    await build.ip("192.0.2.1", ptr="crm.example.net")
    await build.label("crm.example.net", name="CRM", legitimate=True)
    await build.label("ip:192.0.2.50", legitimate=True)
    await build.label("bad.example.net", legitimate=False)
    await build.report(
        "example.com",
        record("192.0.2.1", 90, dkim("mail.example.com"), spf("example.com")),
        failing("192.0.2.1", 5),
        record(
            "198.51.100.7",
            10,
            dkim("news.example.com"),
            spf("bounce.esp.example.net"),
            spf_eval="fail",
        ),
        failing("198.51.100.7", 5, reasons=("forwarded",)),
        record("198.51.100.8", 20, spf("bounce.example.com"), dkim_eval=None),
        failing("203.0.113.9", 50),
        record("203.0.113.10", 3, dkim("example.com"), spf_eval="fail"),
        p="none",
    )
    await build.report(
        "example.net",
        record("192.0.2.80", 100, dkim("example.net"), header_from="example.net"),
        failing("203.0.113.20", 10, header_from="example.net", reasons=("sampled_out",)),
        failing("203.0.113.21", 4, header_from="example.net", disposition="quarantine"),
        p="quarantine",
        pct=50,
        adkim="s",
        aspf="s",
    )
    await build.report(
        "example.org",
        failing("203.0.113.30", 8, header_from="example.org", disposition="reject"),
        p="reject",
        adkim="s",
        aspf="s",
    )
    await build.report(
        "news.example.com",
        record("192.0.2.50", 5, header_from="news.example.com"),
        failing("192.0.2.50", 5, header_from="news.example.com"),
        p="reject",
        pct=100,
    )
    await build.report("shop.example.com", begin=DAY - timedelta(days=40))
    return build


async def readiness(db: AsyncSession, **kwargs: object) -> dict:
    """The readiness of every domain, by name."""
    found = await enforcement_readiness(db, identify=identify, now=NOW, **kwargs)
    return {item.domain: item for item in found}


async def test_empty_database(db: AsyncSession) -> None:
    assert await enforcement_readiness(db, identify=identify) == []


async def test_almost_ready_with_failing_legitimate_senders(db: AsyncSession) -> None:
    await build_domains(db)

    com = (await readiness(db))["example.com"]

    assert (com.since, com.until) == (NOW - timedelta(days=30), NOW)
    assert com.policy is not None and com.policy.p == "none"
    assert (com.messages, com.legitimate_messages, com.legitimate_aligned) == (183, 130, 120)
    assert com.legitimate_rate == pytest.approx(120 / 130)
    assert com.verdict == "almost"
    assert [(r.code, r.message) for r in com.reasons] == [
        ("pass_rate", "92.3% of legitimate mail passes DMARC aligned"),
        ("failing_senders", "Legitimate mail fails from CRM, mx.esp.example.net"),
    ]
    assert [(f.key, f.name, f.messages, f.failing) for f in com.failing_senders] == [
        ("crm.example.net", "CRM", 95, 5),
        ("mx.esp.example.net", "mx.esp.example.net", 15, 5),
    ]
    assert [
        (s.change, s.legitimate_messages, s.other_messages, s.legitimate_senders) for s in com.steps
    ] == [
        ("p=quarantine", 10, 50, ["CRM", "mx.esp.example.net"]),
        ("p=reject", 10, 50, ["CRM", "mx.esp.example.net"]),
        ("adkim=s", 10, 0, ["mx.esp.example.net"]),
        ("aspf=s", 20, 0, ["relay.example.net"]),
    ]
    asdict(com)


async def test_ready_with_sampling_still_to_raise(db: AsyncSession) -> None:
    await build_domains(db)

    net = (await readiness(db))["example.net"]

    assert net.verdict == "ready"
    assert net.legitimate_rate == 1.0
    assert [(s.change, s.legitimate_messages, s.other_messages) for s in net.steps] == [
        ("p=reject", 0, 14),
        ("pct=100", 0, 10),
    ]
    assert [r.code for r in net.reasons] == ["pass_rate"]


async def test_no_legitimate_mail_is_ready(db: AsyncSession) -> None:
    await build_domains(db)

    org = (await readiness(db))["example.org"]

    assert org.verdict == "ready"
    assert org.legitimate_rate is None
    assert org.steps == []
    assert [(r.code, r.message) for r in org.reasons] == [
        (
            "no_legitimate_mail",
            "No legitimate mail from example.org in the window: enforcing blocks only mail that"
            " is not yours",
        ),
        ("enforcing", "example.org already enforces p=reject"),
    ]


async def test_not_yet_and_no_reports(db: AsyncSession) -> None:
    await build_domains(db)

    found = await readiness(db)

    news = found["news.example.com"]
    assert (news.verdict, news.legitimate_rate) == ("not_yet", 0.5)
    shop = found["shop.example.com"]
    # Without reports in the window there is nothing to judge, which is not "not yet".
    assert (shop.verdict, shop.policy, shop.messages) == ("no_reports", None, 0)
    assert [(r.code, r.message) for r in shop.reasons] == [
        ("no_reports", "No reports for shop.example.com in the window")
    ]


async def test_thresholds_and_scope(db: AsyncSession) -> None:
    build = await build_domains(db)
    com = await build.domain("example.com")
    shop = await build.domain("shop.example.com")

    strict = await readiness(db, thresholds=Thresholds(ready_rate=0.9, almost_rate=0.5))
    scoped = await enforcement_readiness(
        db,
        Scope(domain_ids=[com.id, shop.id], since=DAY - timedelta(days=50), until=NOW),
        identify=identify,
    )

    assert strict["example.com"].verdict == "ready"
    assert strict["news.example.com"].verdict == "almost"
    assert [(item.domain, item.verdict) for item in scoped] == [
        ("example.com", "almost"),
        ("shop.example.com", "ready"),
    ]


async def test_default_identification_and_clock(db: AsyncSession) -> None:
    build = Builder(db)
    await build.domain("example.com")

    (item,) = await enforcement_readiness(db)

    assert item.verdict == "no_reports"
