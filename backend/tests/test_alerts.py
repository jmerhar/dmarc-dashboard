"""Alerts: raised once, kept while they hold, resolved and reopened, notified as one message."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.testing.notify import RecordingSender
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from dmarc_dashboard.alerts import Condition, evaluate, reconcile
from dmarc_dashboard.alerts import conditions as gatherers
from dmarc_dashboard.alerts.engine import MAX_LISTED, compose, mark_notified
from dmarc_dashboard.models import Alert, AppConfig, Base, DnsCheck, Domain, FetchRun, Report, User
from dmarc_dashboard.vault import VAULT, load_vault

NOW = datetime(2026, 6, 15, 12, tzinfo=UTC)
URL = "ntfy://ntfy.example.com/dmarc"


@pytest.fixture
async def sessionmaker(data_dir: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A schema in the throwaway data directory, with the settings' key loaded."""
    load_vault(data_dir)
    engine = create_engine(f"sqlite+aiosqlite:///{data_dir / 'test.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield create_sessionmaker(engine)
    await engine.dispose()


def condition(key: str = "dns:example.com:dmarc_no_rua", **changes) -> Condition:
    """A condition about example.com."""
    values = {
        "key": key,
        "kind": "actionable",
        "code": key.rsplit(":", 1)[-1],
        "domain": "example.com",
        "title": f"title of {key}",
    }
    return Condition(**{**values, **changes})


async def add(sessionmaker, *rows) -> None:
    """Store rows in one transaction."""
    async with session_scope(sessionmaker, write=True) as db:
        db.add_all(rows)


async def alerts(sessionmaker) -> dict[str, Alert]:
    """Every alert, by key."""
    async with session_scope(sessionmaker) as db:
        return {a.key: a for a in (await db.execute(select(Alert))).scalars()}


async def run(sessionmaker, conditions, at=NOW):
    """Reconcile with ``conditions`` in a transaction of its own."""
    async with session_scope(sessionmaker, write=True) as db:
        return await reconcile(db, conditions, at)


async def test_a_condition_opens_an_alert_on_its_domain(sessionmaker) -> None:
    await add(sessionmaker, Domain(name="example.com"))
    outcome = await run(sessionmaker, [condition(details={"a": 1}), condition("x", domain=None)])

    assert len(outcome.opened) == 2
    stored = await alerts(sessionmaker)
    alert = stored["dns:example.com:dmarc_no_rua"]
    assert (alert.status, alert.kind, alert.code, alert.details) == (
        "open",
        "actionable",
        "dmarc_no_rua",
        {"a": 1},
    )
    assert alert.domain_id is not None and stored["x"].domain_id is None
    assert alert.first_seen == alert.last_seen == NOW


async def test_a_condition_that_holds_refreshes_its_alert(sessionmaker) -> None:
    await run(sessionmaker, [condition()])
    later = NOW + timedelta(hours=1)
    outcome = await run(sessionmaker, [condition(title="new words", kind="suspicious")], later)

    assert (outcome.opened, outcome.reopened, outcome.resolved) == ([], [], [])
    alert = (await alerts(sessionmaker))["dns:example.com:dmarc_no_rua"]
    assert (alert.title, alert.kind, alert.first_seen, alert.last_seen) == (
        "new words",
        "suspicious",
        NOW,
        later,
    )


async def test_an_acknowledged_alert_stays_acknowledged_while_it_holds(sessionmaker) -> None:
    await run(sessionmaker, [condition()])
    async with session_scope(sessionmaker, write=True) as db:
        (await db.execute(select(Alert))).scalar_one().status = "acknowledged"
    await run(sessionmaker, [condition()])

    assert (await alerts(sessionmaker))["dns:example.com:dmarc_no_rua"].status == "acknowledged"


async def test_alerts_resolve_and_reopen(sessionmaker) -> None:
    await run(sessionmaker, [condition()])
    async with session_scope(sessionmaker, write=True) as db:
        alert = (await db.execute(select(Alert))).scalar_one()
        alert.status, alert.notified_at = "acknowledged", NOW
    resolved = await run(sessionmaker, [], NOW + timedelta(days=1))
    again = await run(sessionmaker, [], NOW + timedelta(days=2))
    reopened = await run(sessionmaker, [condition()], NOW + timedelta(days=3))

    assert [a.key for a in resolved.resolved] == ["dns:example.com:dmarc_no_rua"]
    assert again.resolved == []
    assert [a.key for a in reopened.reopened] == ["dns:example.com:dmarc_no_rua"]
    alert = (await alerts(sessionmaker))["dns:example.com:dmarc_no_rua"]
    assert (alert.status, alert.resolved_at, alert.notified_at, alert.acknowledged_by) == (
        "open",
        None,
        None,
        None,
    )


async def test_new_alerts_go_out_once_in_one_message(sessionmaker) -> None:
    sender = RecordingSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL))
    gathered = [condition("a", kind="operational"), condition("b")]

    first = await _evaluate(sessionmaker, sender, gathered)
    await _evaluate(sessionmaker, sender, gathered)

    assert len(first.opened) == 2
    (sent,) = sender.sent
    assert sent.urls == [URL]
    assert (sent.title, sent.body_format) == ("2 new DMARC alerts", "markdown")
    assert sent.body.splitlines() == [
        "DMARC Dashboard raised 2 alerts.",
        "",
        "**To fix**",
        "",
        "- title of b",
        "",
        "**Monitoring**",
        "",
        "- title of a",
    ]
    assert all(a.notified_at == NOW for a in (await alerts(sessionmaker)).values())


async def test_a_notification_that_fails_is_sent_with_the_next(sessionmaker) -> None:
    sender = RecordingSender()
    sender.accept = False
    await add(sessionmaker, AppConfig(id=1, notify_url=URL))
    await _evaluate(sessionmaker, sender, [condition("a")])
    sender.accept = True
    await _evaluate(sessionmaker, sender, [condition("a"), condition("b")])

    assert [s.title for s in sender.sent] == [
        "1 new DMARC alert",
        "2 new DMARC alerts",
    ]


async def test_acknowledged_alerts_are_not_sent(sessionmaker) -> None:
    sender = RecordingSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL))
    await run(sessionmaker, [condition()])
    async with session_scope(sessionmaker, write=True) as db:
        (await db.execute(select(Alert))).scalar_one().status = "acknowledged"
    await _evaluate(sessionmaker, sender, [condition()])
    assert sender.sent == []


async def test_resolutions_are_sent_when_wanted(sessionmaker) -> None:
    sender = RecordingSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL, notify_resolved=True))
    await _evaluate(sessionmaker, sender, [condition("a"), condition("b")])
    await run(sessionmaker, [condition("a"), condition("b"), condition("never-sent")])
    async with session_scope(sessionmaker, write=True) as db:
        config = await db.get(AppConfig, 1)
        config.notify_url = URL
    sender.sent.clear()
    sender.accept = False
    await _evaluate(sessionmaker, sender, [condition("b")])

    resolutions = [s for s in sender.sent if s.title.endswith("resolved")]
    assert [s.title for s in resolutions] == ["1 DMARC alert resolved"]
    assert "- title of a" in resolutions[0].body
    assert resolutions[0].body_format == "markdown"
    assert not any("never-sent" in s.body for s in resolutions)


async def test_nothing_is_sent_without_a_url(sessionmaker) -> None:
    sender = RecordingSender()
    await _evaluate(sessionmaker, sender, [condition()])
    assert sender.sent == []
    assert (await alerts(sessionmaker))["dns:example.com:dmarc_no_rua"].notified_at is None


def test_a_long_list_is_cut_short() -> None:
    many = [Alert(key=f"k{i}", kind="suspicious", title=f"t{i}", first_seen=NOW) for i in range(20)]
    body = compose(many, "heading")
    assert body.count("\n- ") == MAX_LISTED
    assert body.endswith("…and 5 more.")


async def _evaluate(sessionmaker, sender, gathered):
    """Evaluate with ``gathered`` standing in for the conditions found in the data."""

    async def gather(db, now):
        return gathered

    original = gatherers.gather
    gatherers.gather = gather
    try:
        return await evaluate(sessionmaker, sender, clock=lambda: NOW)
    finally:
        gatherers.gather = original


# --- what the conditions are gathered from -------------------------------------------------


def a_check(domain_id: int, at: datetime, findings=(), changes=()) -> DnsCheck:
    """A DNS check with the given findings and changes."""
    return DnsCheck(
        domain_id=domain_id,
        checked_at=at,
        result={"domain": "example.com", "findings": list(findings)},
        changes=list(changes),
    )


def finding(code: str, severity: str = "problem", **detail) -> dict:
    """A DNS finding as a check stores it."""
    return {"code": code, "severity": severity, "message": f"{code} happened", "detail": detail}


async def test_the_latest_dns_check_raises_its_problems_and_warnings(sessionmaker) -> None:
    await add(sessionmaker, Domain(id=1, name="example.com"), Domain(id=2, name="example.net"))
    await add(
        sessionmaker,
        a_check(1, NOW - timedelta(days=1), [finding("old_problem")]),
        a_check(
            1,
            NOW,
            [
                finding("dmarc_no_rua"),
                finding("dkim_key_short", "warning", selector="s1"),
                finding("dkim_key_short", "warning", selector="s2"),
                finding("mta_sts_missing", "info"),
            ],
            [finding("dmarc_policy_weakened"), finding("spf_changed", "info")],
        ),
    )
    async with session_scope(sessionmaker) as db:
        found = await gatherers.dns_conditions(db)

    by_key = {c.key: c for c in found}
    assert set(by_key) == {
        "dns:example.com:dmarc_no_rua",
        "dns:example.com:dkim_key_short:s1",
        "dns:example.com:dkim_key_short:s2",
        "dns-change:example.com:dmarc_policy_weakened",
        "dns-change:example.com:spf_changed",
    }
    assert by_key["dns:example.com:dmarc_no_rua"].title == "example.com: dmarc_no_rua happened"
    assert by_key["dns:example.com:dkim_key_short:s1"].details == {
        "severity": "warning",
        "selector": "s1",
    }
    assert by_key["dns-change:example.com:dmarc_policy_weakened"].kind == "suspicious"
    assert by_key["dns-change:example.com:spf_changed"].kind == "actionable"


async def test_without_a_mailbox_there_is_one_operational_condition(sessionmaker) -> None:
    async with session_scope(sessionmaker) as db:
        assert await gatherers.operational_conditions(db, NOW) == []
    await add(sessionmaker, User(name="Ana", login="ana", password_hash="x"))
    async with session_scope(sessionmaker) as db:
        found = await gatherers.operational_conditions(db, NOW)
    assert [c.key for c in found] == ["mailbox:not_configured"]


def configured(**changes) -> AppConfig:
    """Settings with a mailbox."""
    values = {
        "id": 1,
        "mail_source": "imap",
        "imap_host": "imap.example.com",
        "imap_username": "reports@example.com",
        "imap_password": "secret",
    }
    return AppConfig(**{**values, **changes})


def a_report(domain_id: int, report_id: str, end: datetime) -> Report:
    """A report about the domain that ended at ``end``."""
    return Report(
        domain_id=domain_id,
        org_name="receiver.example",
        report_id=report_id,
        begin=end - timedelta(days=1),
        end=end,
        file_path=f"reports/{report_id}.xml",
        sha256=report_id.ljust(64, "0"),
        source="import:x",
    )


async def test_a_refused_login_and_failing_fetches_are_raised(sessionmaker) -> None:
    await add(
        sessionmaker,
        configured(mail_status="auth_failed", mail_error="AUTHENTICATIONFAILED"),
        *[
            FetchRun(
                trigger="schedule",
                started_at=NOW - timedelta(minutes=i),
                status="failed",
                error=f"e{i}",
            )
            for i in range(3)
        ],
        FetchRun(trigger="schedule", started_at=NOW, status="not_configured"),
    )
    async with session_scope(sessionmaker) as db:
        found = {c.key: c for c in await gatherers.operational_conditions(db, NOW)}

    assert found["mailbox:auth_failed"].title.endswith("AUTHENTICATIONFAILED")
    assert found["fetch:failing"].title == "The last 3 fetches failed; the latest said: e0"


async def test_one_success_among_the_last_fetches_is_enough(sessionmaker) -> None:
    await add(
        sessionmaker,
        configured(alert_thresholds={"fetch_failures": 2}),
        FetchRun(trigger="schedule", started_at=NOW, status="failed"),
        FetchRun(trigger="schedule", started_at=NOW - timedelta(hours=1), status="ok"),
        FetchRun(trigger="schedule", started_at=NOW - timedelta(hours=2), status="failed"),
    )
    async with session_scope(sessionmaker) as db:
        assert await gatherers.operational_conditions(db, NOW) == []


async def test_a_domain_without_recent_reports_is_raised(sessionmaker) -> None:
    await add(
        sessionmaker,
        configured(mail_error=None),
        Domain(id=1, name="example.com"),
        Domain(id=2, name="example.net"),
    )
    await add(
        sessionmaker,
        a_report(1, "old", NOW - timedelta(days=5)),
        a_report(2, "recent", NOW - timedelta(days=1)),
        a_report(2, "older", NOW - timedelta(days=9)),
    )
    async with session_scope(sessionmaker) as db:
        found = await gatherers.operational_conditions(db, NOW)

    assert [c.key for c in found] == ["reports:example.com:missing"]
    assert found[0].title == (
        "example.com: no report has covered the last 3 days; the latest ended 10 Jun 2026."
    )


async def test_gather_joins_every_source(sessionmaker) -> None:
    await add(sessionmaker, User(name="Ana", login="ana", password_hash="x"))
    async with session_scope(sessionmaker) as db:
        found = await gatherers.gather(db, NOW)
    assert [c.key for c in found] == ["mailbox:not_configured"]


async def test_a_resolution_goes_out_after_its_alert_did(sessionmaker) -> None:
    sender = RecordingSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL, notify_resolved=True))
    await _evaluate(sessionmaker, sender, [condition("a")])
    await _evaluate(sessionmaker, sender, [])

    assert [s.title for s in sender.sent] == [
        "1 new DMARC alert",
        "1 DMARC alert resolved",
    ]


class SlowSender(RecordingSender):
    """Takes its time to answer, as a notification service can; ``entered`` is set meanwhile."""

    def __init__(self) -> None:
        super().__init__()
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def send(self, urls, title, body, *, body_format="text") -> bool:
        self.entered.set()
        await asyncio.wait_for(self.release.wait(), 10)
        return await super().send(urls, title, body)


async def test_the_database_stays_free_for_writes_while_a_notification_goes_out(
    sessionmaker, data_dir: Path
) -> None:
    sender = SlowSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL))
    evaluation = asyncio.create_task(_evaluate(sessionmaker, sender, [condition("a")]))
    await asyncio.wait_for(sender.entered.wait(), 5)
    # The fetcher, or the web application, writing through a connection of its own.
    other = create_engine(f"sqlite+aiosqlite:///{data_dir / 'test.db'}")
    try:
        start = time.monotonic()
        async with session_scope(create_sessionmaker(other), write=True) as db:
            db.add(User(name="Bo", login="bo", password_hash="x"))
        took = time.monotonic() - start
    finally:
        sender.release.set()
        await other.dispose()
    await evaluation

    assert took < 2
    assert (await alerts(sessionmaker))["a"].notified_at == NOW


async def test_an_alert_notified_meanwhile_keeps_its_time(sessionmaker) -> None:
    await run(sessionmaker, [condition("a"), condition("b")])
    earlier = NOW - timedelta(hours=1)
    async with session_scope(sessionmaker, write=True) as db:
        stored = {a.key: a for a in (await db.execute(select(Alert))).scalars()}
        stored["a"].notified_at = earlier
        ids = [alert.id for alert in stored.values()]
    async with session_scope(sessionmaker, write=True) as db:
        await mark_notified(db, ids, NOW)

    found = await alerts(sessionmaker)
    assert (found["a"].notified_at, found["b"].notified_at) == (earlier, NOW)


async def test_only_resolutions_to_send_mark_nothing(sessionmaker) -> None:
    sender = RecordingSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL, notify_resolved=True))
    await _evaluate(sessionmaker, sender, [condition("a")])
    await add(sessionmaker, Domain(name="example.com"))
    await _evaluate(sessionmaker, sender, [])

    assert [s.title for s in sender.sent] == [
        "1 new DMARC alert",
        "1 DMARC alert resolved",
    ]


async def test_secrets_stored_under_a_lost_key_raise_operational_conditions(
    sessionmaker, data_dir: Path
) -> None:
    await add(
        sessionmaker, configured(notify_url=URL), User(name="Ana", login="ana", password_hash="x")
    )
    VAULT.configure("a key that encrypted nothing here")
    try:
        async with session_scope(sessionmaker) as db:
            found = [c.key for c in await gatherers.operational_conditions(db, NOW)]
        sender = RecordingSender()
        await _evaluate(sessionmaker, sender, [condition("a")])
    finally:
        load_vault(data_dir)

    assert found == ["notify:url_unreadable", "mailbox:password_unreadable"]
    # Nowhere to send to, and the alert waits to be sent once the URL is entered again.
    assert sender.sent == []
    assert (await alerts(sessionmaker))["a"].notified_at is None


async def test_an_empty_password_is_no_mailbox(sessionmaker) -> None:
    await add(
        sessionmaker, configured(imap_password=""), User(name="Ana", login="ana", password_hash="x")
    )
    async with session_scope(sessionmaker) as db:
        found = [c.key for c in await gatherers.operational_conditions(db, NOW)]
    assert found == ["mailbox:not_configured"]


async def test_an_ignored_domain_raises_nothing(sessionmaker) -> None:
    await add(
        sessionmaker,
        configured(),
        Domain(id=1, name="example.com", ignored=True),
        Domain(id=2, name="example.net"),
    )
    await add(
        sessionmaker,
        a_check(1, NOW, [finding("dmarc_no_rua")], [finding("dmarc_policy_weakened")]),
        a_check(2, NOW, [finding("dmarc_no_rua")]),
        a_report(1, "old", NOW - timedelta(days=5)),
        a_report(2, "older", NOW - timedelta(days=9)),
    )
    async with session_scope(sessionmaker) as db:
        dns = [c.key for c in await gatherers.dns_conditions(db)]
        operational = [c.key for c in await gatherers.operational_conditions(db, NOW)]

    assert dns == ["dns:example.net:dmarc_no_rua"]
    assert operational == ["reports:example.net:missing"]


def test_days_are_written_day_first_without_a_leading_zero() -> None:
    from dmarc_dashboard.alerts.engine import day_name

    assert day_name(datetime(2026, 12, 4, tzinfo=UTC)) == "4 Dec 2026"


async def test_a_domain_ignored_after_its_conditions_were_gathered_is_not_alerted(
    sessionmaker,
) -> None:
    sender = RecordingSender()
    await add(
        sessionmaker,
        AppConfig(id=1, notify_url=URL),
        Domain(name="example.com"),
        Domain(name="example.net"),
    )
    await _evaluate(sessionmaker, sender, [condition("dns:example.com:dmarc_no_rua")])
    async with session_scope(sessionmaker, write=True) as db:
        alert = (await db.execute(select(Alert))).scalar_one()
        alert.status, alert.resolved_at = "resolved", NOW
        domain = (await db.execute(select(Domain).where(Domain.name == "example.com"))).scalar_one()
        domain.ignored = True
    sender.sent.clear()

    # Gathered before the domain was ignored, reconciled after.
    outcome = await _evaluate(
        sessionmaker,
        sender,
        [
            condition("dns:example.com:dmarc_no_rua"),
            condition("dns:example.com:spf_missing"),
            condition("dns:example.net:dmarc_no_rua", domain="example.net"),
            condition("fetch:failing", domain=None),
        ],
    )

    assert sorted(alert.key for alert in outcome.opened) == [
        "dns:example.net:dmarc_no_rua",
        "fetch:failing",
    ]
    assert outcome.reopened == []
    stored = await alerts(sessionmaker)
    assert stored["dns:example.com:dmarc_no_rua"].status == "resolved"
    assert "dns:example.com:spf_missing" not in stored
    assert "example.com" not in sender.sent[0].body


def test_report_text_cannot_add_formatting_links_or_html() -> None:
    from dmarc_dashboard.alerts.engine import escape

    assert escape("[click](https://evil.example) *bold* <img src=x> a_b `c` \\ & d") == (
        "\\[click\\]\\(https://evil.example\\) \\*bold\\* &lt;img src=x&gt; "
        "a\\_b \\`c\\` \\\\ &amp; d"
    )


def test_a_notification_names_the_domain_once_and_links_to_the_alerts() -> None:
    domain = Domain(name="example.com")
    listed = [
        Alert(
            key="k1",
            kind="actionable",
            title="example.com: SPF is missing",
            first_seen=NOW,
            domain=domain,
        ),
        Alert(key="k2", kind="operational", title="The mailbox refused the login", first_seen=NOW),
        Alert(key="k3", kind="unexpected", title="something new", first_seen=NOW),
    ]

    body = compose(listed, "intro", "https://dmarc.example.com/")

    assert body.splitlines() == [
        "intro",
        "",
        "**To fix**",
        "",
        "- **example.com**: SPF is missing",
        "",
        "**Monitoring**",
        "",
        "- The mailbox refused the login",
        "",
        "**Unexpected**",
        "",
        "- something new",
        "",
        "[Open the alerts](https://dmarc.example.com/#/alerts)",
    ]


async def test_the_dashboards_address_reaches_the_notification(sessionmaker) -> None:
    sender = RecordingSender()
    await add(sessionmaker, AppConfig(id=1, notify_url=URL))

    async def gather(db, now):
        return [condition("a")]

    original = gatherers.gather
    gatherers.gather = gather
    try:
        await evaluate(
            sessionmaker, sender, clock=lambda: NOW, public_url="https://dmarc.example.com"
        )
    finally:
        gatherers.gather = original

    assert sender.sent[0].body.endswith("[Open the alerts](https://dmarc.example.com/#/alerts)")
