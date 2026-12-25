"""The dashboard's API: the overview of every domain and one domain in depth."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import date, timedelta

import httpx
import pytest
from analysis_helpers import Builder, dkim, failing, record, spf
from fastapi import FastAPI
from jigkit.db import session_scope
from jigkit.models import utcnow
from sqlalchemy import select

from dmarc_dashboard.dns_checks import DomainCheck, Finding
from dmarc_dashboard.models import Alert, AppConfig, DnsCheck, FetchRequest

pytestmark = pytest.mark.usefixtures("no_network")

#: The start of the day three days ago: inside every period the tests ask for.
RECENT = (utcnow() - timedelta(days=3)).replace(hour=0, minute=0, second=0, microsecond=0)
#: Long before the default period of 30 days.
OLD = RECENT - timedelta(days=100)


@asynccontextmanager
async def build(app: FastAPI) -> AsyncIterator[Builder]:
    """A :class:`Builder` writing to the application's database, committed when the block ends."""
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        yield Builder(db)


def alert(key: str, kind: str, status: str = "open", domain_id: int | None = None, **kw) -> Alert:
    """An alert row with the fields the API shows."""
    return Alert(
        key=key,
        kind=kind,
        code=kw.pop("code", "test"),
        domain_id=domain_id,
        title=kw.pop("title", key),
        status=status,
        **kw,
    )


@pytest.mark.parametrize("path", ["/api/domains", "/api/overview", "/api/domains/example.com"])
async def test_every_route_needs_a_login(new_client, app, path: str) -> None:
    async with build(app) as b:
        await b.report("example.com", record())
    async with new_client() as anonymous:
        assert (await anonymous.get(path)).status_code == 401


async def test_an_empty_database_has_an_empty_overview(client: httpx.AsyncClient, user) -> None:
    body = (await client.get("/api/overview")).json()

    assert body["domains"] == []
    assert body["alerts"] == {"actionable": 0, "suspicious": 0, "operational": 0}
    assert (body["reports"], body["messages"], body["aligned_pass"]) == (0, 0, 0)
    assert (await client.get("/api/domains")).json() == []


async def test_the_period_starts_at_midnight_days_ago(client: httpx.AsyncClient, user) -> None:
    body = (await client.get("/api/overview", params={"days": 7})).json()

    since = body["since"]
    expected = (utcnow() - timedelta(days=7)).date().isoformat()
    assert since.startswith(f"{expected}T00:00:00")
    assert body["until"] > since


@pytest.mark.parametrize("days", [0, -1, 3661])
@pytest.mark.parametrize("path", ["/api/overview", "/api/domains/example.com"])
async def test_days_outside_the_bounds_are_refused(client, user, path: str, days: int) -> None:
    assert (await client.get(path, params={"days": days})).status_code == 422


@pytest.mark.parametrize("days", [1, 3660])
async def test_days_at_the_bounds_are_accepted(client, user, days: int) -> None:
    assert (await client.get("/api/overview", params={"days": days})).status_code == 200


async def test_the_overview_has_a_card_per_domain(client: httpx.AsyncClient, user, app) -> None:
    async with build(app) as b:
        await b.report(
            "example.com",
            record("192.0.2.1", 10),
            failing("192.0.2.2", 5),
            org="reporter.example",
            begin=RECENT,
            p="reject",
        )
        await b.report(
            "example.com", record("192.0.2.1", 5), org="other.example", begin=RECENT, p="reject"
        )
        await b.report("example.net", record("198.51.100.1", 4), begin=RECENT, p="none", pct=50)
        # Only a report from before the period: a card without figures.
        old = await b.report("example.org", record("203.0.113.1", 9), begin=OLD)
        com = await b.domain("example.com")
        net = await b.domain("example.net")
        b.db.add_all(
            [
                alert("a1", "actionable", domain_id=com.id),
                alert("a2", "actionable", domain_id=com.id),
                alert("a3", "suspicious", "acknowledged", domain_id=com.id),
                alert("a4", "suspicious", "resolved", domain_id=net.id),
                alert("a5", "suspicious", domain_id=net.id),
                alert("a6", "operational"),
            ]
        )

    body = (await client.get("/api/overview")).json()
    cards = {card["name"]: card for card in body["domains"]}

    assert [card["name"] for card in body["domains"]] == [
        "example.com",
        "example.net",
        "example.org",
    ]
    com_card = cards["example.com"]
    assert (com_card["messages"], com_card["aligned_pass"], com_card["fail"]) == (20, 15, 5)
    assert com_card["pass_rate"] == pytest.approx(0.75)
    assert (com_card["policy"], com_card["policy_status"]) == ("reject", "enforcing")
    assert com_card["readiness"] in {"ready", "almost", "not_yet"}
    # Only open alerts count; an acknowledged one no longer asks for attention.
    assert com_card["open_alerts"] == 2
    assert com_card["last_report_end"].startswith(RECENT.date().isoformat())

    net_card = cards["example.net"]
    assert (net_card["messages"], net_card["pass_rate"]) == (4, 1.0)
    assert (net_card["policy"], net_card["pct"], net_card["policy_status"]) == (
        "none",
        50,
        "not_enforcing",
    )
    assert net_card["open_alerts"] == 1

    org_card = cards["example.org"]
    assert (org_card["messages"], org_card["aligned_pass"], org_card["fail"]) == (0, 0, 0)
    assert org_card["pass_rate"] is None
    assert org_card["policy"] is org_card["pct"] is org_card["policy_status"] is None
    # Readiness judges every domain; one without reports in the period has nothing to judge.
    assert org_card["readiness"] == "no_reports"
    assert org_card["open_alerts"] == 0
    # Its series is every day of the period, all empty.
    assert len(org_card["days"]) == len(com_card["days"])
    assert all(point["messages"] == 0 for point in org_card["days"])
    assert org_card["last_report_end"].startswith(old.end.date().isoformat())
    assert org_card["last_report_day"] == OLD.date().isoformat()
    assert com_card["last_report_day"] == RECENT.date().isoformat()
    assert body["ignored_domains"] == []

    # Open alerts by kind, a domain's or none.
    assert body["alerts"] == {"actionable": 2, "suspicious": 1, "operational": 1}
    assert (body["reports"], body["messages"], body["aligned_pass"]) == (3, 24, 19)
    assert (await client.get("/api/domains")).json() == [
        "example.com",
        "example.net",
        "example.org",
    ]


async def test_the_daily_series_runs_from_the_periods_start(client, user, app) -> None:
    async with build(app) as b:
        await b.report("example.com", record(count=3), begin=RECENT)
        await b.report("example.net", failing("192.0.2.9", 2), begin=RECENT - timedelta(days=1))

    body = (await client.get("/api/overview", params={"days": 10})).json()
    cards = {card["name"]: card for card in body["domains"]}

    start = date.fromisoformat(body["since"][:10])
    for card in cards.values():
        days = [date.fromisoformat(point["day"]) for point in card["days"]]
        assert days[0] == start
        assert days == [start + timedelta(days=n) for n in range(len(days))]
    # The series ends today, after the last day with mail.
    today = date.fromisoformat(body["until"][:10])
    assert cards["example.com"]["days"][-1]["day"] == today.isoformat()
    assert len(cards["example.com"]["days"]) == (today - start).days + 1
    assert cards["example.com"]["last_report_day"] == RECENT.date().isoformat()
    com_days = {point["day"]: point for point in cards["example.com"]["days"]}
    assert com_days[RECENT.date().isoformat()]["messages"] == 3
    net_days = {point["day"]: point for point in cards["example.net"]["days"]}
    assert net_days[(RECENT - timedelta(days=1)).date().isoformat()]["fail"] == 2


async def test_a_missing_domain_is_404(client: httpx.AsyncClient, user) -> None:
    response = await client.get("/api/domains/example.com")

    assert response.status_code == 404
    assert response.json()["detail"] == "not_found"


async def test_a_domain_without_dns_or_reports_in_the_period(client, user, app) -> None:
    async with build(app) as b:
        await b.report("example.com", record(), begin=OLD)

    body = (await client.get("/api/domains/EXAMPLE.com")).json()

    assert body["name"] == "example.com"
    assert body["dns"] is None
    assert len(body["days"]) == 31
    assert {point["messages"] for point in body["days"]} == {0}
    assert body["days"][-1]["day"] == body["until"][:10]
    assert body["last_report_day"] == OLD.date().isoformat()
    assert body["ignored"] is False
    assert body["readiness"]["verdict"] == "no_reports"
    assert body["coverage"] is None
    assert body["mismatch"]["published"] is None
    assert body["mismatch"]["mismatch"] is False
    assert body["alerts"] == []
    assert body["senders"] == []


async def test_a_domain_in_depth(client: httpx.AsyncClient, user, app) -> None:
    async with build(app) as b:
        await b.report(
            "example.com",
            record("192.0.2.1", 8, dkim("example.com"), spf("example.com")),
            failing("198.51.100.7", 2, spf("example.net", "fail")),
            begin=RECENT,
            p="none",
        )
        await b.report("example.net", record("203.0.113.5", 50), begin=RECENT)
        com = await b.domain("example.com")
        net = await b.domain("example.net")
        older = RECENT - timedelta(days=1)
        b.db.add_all(
            [
                DnsCheck(
                    domain_id=com.id,
                    checked_at=older,
                    result={"dmarc_record": "v=DMARC1; p=none"},
                ),
                DnsCheck(
                    domain_id=com.id,
                    checked_at=RECENT,
                    # Stored without the keys later checks add, which take their defaults.
                    result={"domain": "example.com", "dmarc_record": "v=DMARC1; p=reject"},
                    changes=[
                        {
                            "code": "dmarc_changed",
                            "severity": "info",
                            "message": "The DMARC record changed.",
                        }
                    ],
                ),
                DnsCheck(domain_id=net.id, result={"dmarc_record": "v=DMARC1; p=quarantine"}),
                alert("open", "actionable", domain_id=com.id, first_seen=older),
                alert("ack", "suspicious", "acknowledged", domain_id=com.id, first_seen=RECENT),
                alert("gone", "actionable", "resolved", domain_id=com.id),
                alert("theirs", "actionable", domain_id=net.id),
            ]
        )

    body = (await client.get("/api/domains/example.com", params={"days": 5})).json()

    assert body["core"]["totals"]["messages"] == 10
    assert body["core"]["totals"]["aligned_pass"] == 8
    # From the period's start, five days ago, to today.
    assert len(body["days"]) == 6
    assert body["days"][-1]["day"] == body["until"][:10]
    assert body["last_report_day"] == RECENT.date().isoformat()
    assert sum(point["messages"] for point in body["days"]) == 10
    # Only this domain's senders.
    assert sum(sender["messages"] for sender in body["senders"]) == 10
    # The latest check's record, compared with what reporters saw.
    assert body["dns"]["result"] == {
        "domain": "example.com",
        "dmarc_record": "v=DMARC1; p=reject",
        "dmarc_inherited_from": None,
        "spf_record": None,
        "spf_lookups": None,
        "dkim": {},
        "mx": [],
        "mta_sts": None,
        "tls_rpt": None,
        "findings": [],
        "failed_checks": [],
        "carried": {},
    }
    assert body["dns"]["changes"] == [
        {
            "code": "dmarc_changed",
            "severity": "info",
            "message": "The DMARC record changed.",
            "detail": None,
            "check": None,
        }
    ]
    assert body["mismatch"]["published"]["p"] == "reject"
    assert body["mismatch"]["reported"]["p"] == "none"
    assert body["mismatch"]["mismatch"] is True
    # Open and acknowledged, newest first; never resolved, never another domain's.
    assert [a["title"] for a in body["alerts"]] == ["ack", "open"]
    assert {a["domain"] for a in body["alerts"]} == {"example.com"}


async def test_an_unreadable_dmarc_record_compares_nothing(client, user, app) -> None:
    async with build(app) as b:
        await b.report("example.com", record(), begin=RECENT, p="none")
        com = await b.domain("example.com")
        b.db.add(DnsCheck(domain_id=com.id, result={"domain": "example.com", "dmarc_record": None}))

    body = (await client.get("/api/domains/example.com")).json()

    assert body["dns"]["result"]["dmarc_record"] is None
    assert body["mismatch"]["published"] is None
    assert body["mismatch"]["mismatch"] is False


async def test_a_stored_check_comes_back_whole(client, user, app) -> None:
    check = DomainCheck(
        "example.com",
        dmarc_record="v=DMARC1; p=reject",
        spf_record="v=spf1 -all",
        spf_lookups=0,
        dkim={"s1": "v=DKIM1; p=AAAA", "gone": None},
        mx=["mx.example.com"],
        findings=[Finding("dns_lookup_failed", "warning", "SPF failed.", {"check": "spf"}, "spf")],
        failed_checks=["spf"],
        carried={"spf": "2026-12-03T06:00:00+00:00"},
    )
    async with build(app) as b:
        await b.report("example.com", record(), begin=RECENT)
        com = await b.domain("example.com")
        b.db.add(DnsCheck(domain_id=com.id, result=check.to_dict()))

    body = (await client.get("/api/domains/example.com")).json()

    assert body["dns"]["result"] == check.to_dict()


async def test_the_settings_thresholds_reach_the_analysis(client, user, app) -> None:
    async with build(app) as b:
        await b.report(
            "example.com", record("192.0.2.1", 70), failing("192.0.2.2", 30), begin=RECENT
        )

    def fail_rate_flags(body: dict) -> list[dict]:
        """The flags raised for the overall fail rate."""
        return [flag for flag in body["core"]["flags"] if flag["code"] == "fail_rate"]

    # 30% failing is under the default warn_rate of 40.
    assert fail_rate_flags((await client.get("/api/domains/example.com")).json()) == []

    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        db.add(AppConfig(id=1, alert_thresholds={"warn_rate": 20}))

    flags = fail_rate_flags((await client.get("/api/domains/example.com")).json())
    assert len(flags) == 1


async def test_an_ignored_domain_leaves_the_overview_and_its_alerts(client, user, app) -> None:
    async with build(app) as b:
        await b.report("example.com", record(count=3), begin=RECENT)
        await b.report("forged.example", failing("192.0.2.9", 20), begin=RECENT)
        forged = await b.domain("forged.example")
        b.db.add_all(
            [
                alert("f1", "suspicious", domain_id=forged.id),
                alert("f2", "actionable", "acknowledged", domain_id=forged.id),
                alert("f3", "actionable", "resolved", domain_id=forged.id),
            ]
        )

    ignored = await client.put("/api/domains/Forged.Example", json={"ignored": True})
    body = (await client.get("/api/overview")).json()
    detail = (await client.get("/api/domains/forged.example")).json()
    async with session_scope(app.state.services.sessionmaker) as db:
        statuses = (await db.execute(select(Alert.key, Alert.status, Alert.resolved_at))).all()
        requests = (await db.execute(select(FetchRequest.kind))).scalars().all()

    assert ignored.json() == {"name": "forged.example", "ignored": True}
    assert [card["name"] for card in body["domains"]] == ["example.com"]
    assert body["ignored_domains"] == ["forged.example"]
    assert (body["reports"], body["messages"]) == (1, 3)
    assert body["alerts"] == {"actionable": 0, "suspicious": 0, "operational": 0}
    assert {key: status for key, status, _ in statuses} == {
        "f1": "resolved",
        "f2": "resolved",
        "f3": "resolved",
    }
    # The ones still active are resolved now; the one already resolved is left as it was.
    assert {key for key, _, resolved_at in statuses if resolved_at is not None} == {"f1", "f2"}
    assert requests == []
    # Still kept, and still reachable.
    assert detail["ignored"] is True
    assert detail["core"]["totals"]["messages"] == 20
    assert (await client.get("/api/domains")).json() == ["example.com", "forged.example"]

    again = await client.put("/api/domains/forged.example", json={"ignored": True})
    followed = await client.put("/api/domains/forged.example", json={"ignored": False})
    async with session_scope(app.state.services.sessionmaker) as db:
        requests = (await db.execute(select(FetchRequest.kind))).scalars().all()
    assert again.json()["ignored"] is True
    assert followed.json()["ignored"] is False
    # Following it again has its records checked now.
    assert requests == ["dns"]
    body = (await client.get("/api/overview")).json()
    assert [card["name"] for card in body["domains"]] == ["example.com", "forged.example"]


async def test_alerts_of_an_ignored_domain_raised_meanwhile_are_not_counted(
    client, user, app
) -> None:
    async with build(app) as b:
        await b.report("forged.example", record(), begin=RECENT)
        forged = await b.domain("forged.example")
        forged.ignored = True
        b.db.add_all([alert("f1", "suspicious", domain_id=forged.id), alert("o", "operational")])

    body = (await client.get("/api/overview")).json()

    assert body["alerts"] == {"actionable": 0, "suspicious": 0, "operational": 1}


async def test_following_an_unknown_domain_is_404(client, user) -> None:
    response = await client.put("/api/domains/example.com", json={"ignored": True})
    assert (response.status_code, response.json()["detail"]) == (404, "not_found")
