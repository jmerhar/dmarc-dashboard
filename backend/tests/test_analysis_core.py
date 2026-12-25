"""dmarc-report's summary from stored rows: totals, policies, failing sources and flags."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path

import pytest
from analysis_helpers import DAY, Builder, dkim, failing, open_db, record, spf
from sqlalchemy.ext.asyncio import AsyncSession

from dmarc_dashboard.analysis import Scope, Thresholds
from dmarc_dashboard.analysis.common import (
    Policy,
    percent,
    rate,
    relaxed_aligned,
    subnet_of,
    within,
)
from dmarc_dashboard.analysis.core import (
    all_country_totals,
    all_failing_subnets,
    core_report,
)


@pytest.fixture
async def db(data_dir: Path) -> AsyncIterator[AsyncSession]:
    """A session on an empty database."""
    async with open_db(data_dir) as session:
        yield session


async def build_archive(db: AsyncSession) -> Builder:
    """Two domains' reports with one example of every flag."""
    build = Builder(db)
    await build.report(
        "example.com",
        record("198.51.100.5", 10, dkim("example.com"), spf("example.com")),
        failing("203.0.113.7", 4, dkim("esp.example.net"), spf("esp.example.net")),
        failing("192.0.2.10", 6, spf("example.com", "fail")),
        failing("192.0.2.20", 3),
        failing("192.0.2.30", 6),
        failing("2001:db8:1::1", 2, dkim("example.com", "temperror")),
        record("198.51.100.6", 1, disposition="quarantine"),
        p="none",
    )
    await build.report(
        "example.com", org="yahoo.com", begin=DAY + timedelta(days=1), p="quarantine", pct=50
    )
    await build.report(
        "example.com", begin=DAY + timedelta(days=2), p="quarantine", sp="quarantine", pct=50
    )
    await build.report(
        "example.net",
        record("198.51.100.9", 3, header_from="example.net"),
        failing("198.51.100.77", 2, dkim("example.org"), header_from=None),
        begin=DAY,
    )
    await build.ip("192.0.2.30", country="NL")
    await build.ip("203.0.113.7", country="US")
    await build.ip("2001:db8:1::1", country="NL")
    return build


async def test_empty_database(db: AsyncSession) -> None:
    report = await core_report(db, thresholds=Thresholds(warn_rate=0))

    assert report.overview.reports == 0
    assert report.overview.first_begin is None
    assert report.totals.messages == 0
    assert report.totals.fail_percent == 0
    assert report.totals.dispositions == {}
    assert report.flags == []
    assert report.actionable is False
    assert report.failing_subnets == []


async def test_totals_and_overview(db: AsyncSession) -> None:
    await build_archive(db)

    report = await core_report(db)

    assert report.overview.reports == 4
    assert report.overview.records == 9
    assert report.overview.messages == 37
    assert report.overview.first_begin == DAY
    assert report.overview.last_begin == DAY + timedelta(days=2)
    assert [(r.org_name, r.reports) for r in report.overview.reporters] == [
        ("google.com", 3),
        ("yahoo.com", 1),
    ]
    assert report.overview.domains == ["example.com", "example.net"]
    assert report.totals.aligned_pass == 14
    assert report.totals.fail == 23
    assert report.totals.fail_percent == 62
    assert report.totals.dispositions == {"none": 36, "quarantine": 1}
    assert [
        (d.domain, d.messages, d.aligned_pass, d.fail, d.fail_percent) for d in report.domains
    ] == [
        ("example.com", 32, 11, 21, 65),
        ("example.net", 5, 3, 2, 40),
    ]


async def test_policies_take_the_latest_report_with_defaults(db: AsyncSession) -> None:
    await build_archive(db)

    report = await core_report(db)

    com, net = report.policies
    assert (com.domain, com.p, com.sp, com.np, com.pct, com.status) == (
        "example.com",
        "quarantine",
        "quarantine",
        "quarantine",
        50,
        "partial",
    )
    assert com.seen_at == DAY + timedelta(days=2)
    assert (net.p, net.sp, net.np, net.pct, net.adkim, net.aspf, net.status) == (
        "reject",
        "reject",
        "reject",
        100,
        "r",
        "r",
        "enforcing",
    )


async def test_policy_history_ignores_an_omitted_sp(db: AsyncSession) -> None:
    await build_archive(db)

    history = {item.domain: item for item in (await core_report(db)).policy_history}

    com = history["example.com"]
    assert com.changed is True
    assert [(c.since, c.reporter, c.signature) for c in com.changes] == [
        (DAY, "google.com", "p=none sp=none np=none pct=100 adkim=r aspf=r"),
        (
            DAY + timedelta(days=1),
            "yahoo.com",
            "p=quarantine sp=quarantine np=quarantine pct=50 adkim=r aspf=r",
        ),
    ]
    assert history["example.net"].changed is False


async def test_simultaneous_reports_order_as_dmarc_report_sorts_them(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", org="a.example", p="reject")
    await build.report("example.com", org="b.example", p="none")

    report = await core_report(db)

    assert report.policies[0].p == "reject"
    assert [c.p for c in report.policy_history[0].changes] == ["none", "reject"]


async def test_failing_sources_group_into_ranges(db: AsyncSession) -> None:
    await build_archive(db)

    report = await core_report(db)

    assert report.failing_subnet_count == 4
    assert [
        (s.subnet, s.messages, s.representative_ip, s.country, s.sources)
        for s in report.failing_subnets
    ] == [
        ("192.0.2.0/24", 15, "192.0.2.30", "NL", 3),
        ("203.0.113.0/24", 4, "203.0.113.7", "US", 1),
        ("198.51.100.0/24", 2, "198.51.100.77", None, 1),
        ("2001:db8:1::/64", 2, "2001:db8:1::1", "NL", 1),
    ]
    assert [(c.country, c.messages, c.ranges) for c in report.countries] == [
        ("NL", 17, 2),
        ("US", 4, 1),
        (None, 2, 1),
    ]


async def test_top_n_limits_the_lists_but_not_the_full_ones(db: AsyncSession) -> None:
    await build_archive(db)
    thresholds = Thresholds(top_n=1)

    report = await core_report(db, thresholds=thresholds)

    assert [s.subnet for s in report.failing_subnets] == ["192.0.2.0/24"]
    assert [c.country for c in report.countries] == ["NL"]
    assert len(await all_failing_subnets(db, thresholds=thresholds)) == 4
    assert [c.country for c in await all_country_totals(db)] == ["NL", "US", None]


async def test_ipv6_ranges_follow_the_prefix_threshold(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", failing("2001:db8:1:2::1", 1), failing("2001:db8:1:3::1", 1))

    wide = await all_failing_subnets(db, thresholds=Thresholds(ipv6_prefix=48))
    narrow = await all_failing_subnets(db)

    assert [s.subnet for s in wide] == ["2001:db8:1::/48"]
    assert [s.subnet for s in narrow] == ["2001:db8:1:2::/64", "2001:db8:1:3::/64"]


async def test_flags_in_dmarc_report_order(db: AsyncSession) -> None:
    await build_archive(db)

    report = await core_report(db)

    assert [(f.category, f.severity, f.code, f.message) for f in report.flags] == [
        (
            "policy",
            "actionable",
            "quarantine",
            "example.com is at p=quarantine — consider moving to p=reject once senders are"
            " covered.",
        ),
        (
            "policy",
            "actionable",
            "partial_pct",
            "example.com applies its policy to only pct=50% of mail — the rest is unprotected.",
        ),
        (
            "align",
            "actionable",
            "unaligned",
            "4 msg for example.com authenticated on esp.example.net but did NOT align — legit"
            " sender to configure, or ESP abuse.",
        ),
        (
            "align",
            "actionable",
            "unaligned",
            "2 msg for <none> authenticated on example.org but did NOT align — legit sender to"
            " configure, or ESP abuse.",
        ),
        (
            "align",
            "actionable",
            "aligned_blocked",
            "1 msg passed DMARC alignment yet were quarantined/rejected — review those receivers.",
        ),
        (
            "config",
            "actionable",
            "auth_error",
            "2 msg saw an SPF/DKIM temperror or permerror — check DNS records and DKIM key"
            " publication.",
        ),
        (
            "spoof",
            "spoofing",
            "spoofing",
            "17 msg failed with NO valid authentication (spoofing/forgery). If your policy is at"
            " reject/quarantine these are being blocked.",
        ),
        (
            "info",
            "info",
            "fail_rate",
            "Overall DMARC fail rate is 62% (>= 40% threshold); see the spoofing breakdown below.",
        ),
    ]
    assert report.flags[2].params == {
        "messages": 4,
        "header_from": "example.com",
        "auth_domain": "esp.example.net",
    }
    assert report.actionable is True
    assert report.unaligned[1].header_from is None
    assert (report.auth_error_messages, report.aligned_blocked_messages) == (2, 1)
    assert report.spoofing_messages == 17
    asdict(report)


async def test_not_enforcing_flag(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.org", record(header_from="example.org"), p=None)

    report = await core_report(db)

    assert [(f.code, f.message, f.params) for f in report.flags] == [
        (
            "not_enforcing",
            "example.org is at p=none — mail claiming this domain is NOT protected.",
            {"p": "none"},
        )
    ]
    assert report.actionable is True


async def test_spoofing_and_info_alone_are_not_actionable(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", record(count=1), failing("192.0.2.1", 1))

    report = await core_report(db, thresholds=Thresholds(warn_rate=50))

    assert [f.code for f in report.flags] == ["spoofing", "fail_rate"]
    assert report.actionable is False
    assert [f.code for f in (await core_report(db, thresholds=Thresholds(warn_rate=51))).flags] == [
        "spoofing"
    ]


async def test_a_clean_archive_raises_nothing(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", record(count=5, disposition="none"))

    report = await core_report(db)

    assert report.flags == []
    assert report.actionable is False


async def test_auth_results_without_a_domain_are_not_listed(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report("example.com", failing("192.0.2.1", 2, spf("", "pass")))

    report = await core_report(db)

    assert report.unaligned == []
    assert report.spoofing_messages == 0


async def test_scope_filters_by_domain_and_begin(db: AsyncSession) -> None:
    build = await build_archive(db)
    net = await build.domain("example.net")

    by_domain = await core_report(db, Scope(domain_ids=[net.id]))
    later = await core_report(db, Scope(since=DAY + timedelta(days=1)))
    earlier = await core_report(db, Scope(until=DAY + timedelta(days=1)))

    assert by_domain.overview.domains == ["example.net"]
    assert by_domain.totals.messages == 5
    assert later.overview.reports == 2
    assert later.totals.messages == 0
    assert earlier.overview.reports == 2
    assert earlier.totals.messages == 37


def test_thresholds_from_overrides() -> None:
    assert Thresholds.from_overrides(None) == Thresholds()
    custom = Thresholds.from_overrides({"warn_rate": 25.0, "spike_factor": 2, "unknown": "x"})
    assert (custom.warn_rate, custom.spike_factor) == (25, 2.0)
    assert isinstance(custom.warn_rate, int)
    assert isinstance(custom.spike_factor, float)
    resolved = Thresholds(warn_rate=40.0, spike_factor=3, min_messages=5.0)
    assert (repr(resolved.warn_rate), repr(resolved.spike_factor)) == ("40", "3.0")


@pytest.mark.parametrize(
    ("overrides", "problem"),
    [
        ({"top_n": True}, "must be a number"),
        ({"top_n": "5"}, "must be a number"),
        ({"top_n": 2.5}, "whole number"),
        ({"ready_rate": -0.1}, "negative"),
    ],
)
def test_thresholds_reject_bad_overrides(overrides: dict[str, object], problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        Thresholds.from_overrides(overrides)


def test_helpers() -> None:
    assert within("mail.example.com", "example.com")
    assert not within("badexample.com", "example.com")
    assert relaxed_aligned("example.com", "news.example.com", "example.com")
    assert relaxed_aligned("a.example.com", "b.example.com", "example.com")
    assert not relaxed_aligned("example.net", "example.com", "example.com")
    assert subnet_of("192.0.2.77", 24, 64) == "192.0.2.0/24"
    assert subnet_of("not-an-address", 24, 64) == "not-an-address"
    assert rate(1, 4) == 0.25
    assert rate(1, 0) is None
    assert percent(2, 3) == 66
    assert percent(1, 0) == 0
    assert (
        Policy.of(None, np="reject").signature == "p=none sp=none np=reject pct=100 adkim=r aspf=r"
    )


async def test_failing_ranges_carry_their_most_common_network(db: AsyncSession) -> None:
    build = Builder(db)
    await build.report(
        "example.com",
        failing("192.0.2.1", 9),
        failing("192.0.2.2", 1),
        failing("192.0.2.3", 1),
        failing("192.0.2.4", 1),
        failing("198.51.100.1", 1),
        failing("198.51.100.2", 1),
        failing("203.0.113.1", 1),
        failing("2001:db8::1", 1),
    )
    await build.ip("192.0.2.1", asn=64501, as_org="Busy Example")
    await build.ip("192.0.2.2", asn=64500, as_org="Example Transit")
    await build.ip("192.0.2.3", asn=64500, as_org="Example Transit")
    await build.ip("192.0.2.4", asn=64500, as_org="Example Transit Old")
    await build.ip("198.51.100.1", asn=64511, as_org="Higher Example")
    await build.ip("198.51.100.2", asn=64510)
    await build.ip("203.0.113.1", country="NL")

    subnets = {s.subnet: (s.asn, s.as_org) for s in await all_failing_subnets(db)}

    assert subnets == {
        "192.0.2.0/24": (64500, "Example Transit"),
        "198.51.100.0/24": (64510, None),
        "203.0.113.0/24": (None, None),
        "2001:db8::/64": (None, None),
    }
