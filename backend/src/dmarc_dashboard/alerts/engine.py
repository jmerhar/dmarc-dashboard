"""Reconciling the alert table with the conditions that hold, and notifying."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Literal

from jigkit.db import session_scope
from jigkit.models import utcnow
from jigkit.notify import Sender
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ..appconfig import read_config
from ..models import Alert, Domain

logger = logging.getLogger(__name__)

type Kind = Literal["actionable", "suspicious", "operational"]

#: The order alerts are listed in a notification: what to fix first.
KIND_ORDER: dict[str, int] = {"actionable": 0, "suspicious": 1, "operational": 2}
#: The notification's title.
TITLE = "DMARC Dashboard"
#: Alerts listed in one notification before the rest are summed up.
MAX_LISTED = 15


def day_name(moment: date) -> str:
    """A day as alerts write it, such as ``4 Dec 2026``: day first, the month in words."""
    return f"{moment.day} {moment:%b %Y}"


@dataclass(frozen=True)
class Condition:
    """Something that holds now and deserves an alert while it does."""

    #: Identifies the condition across evaluations, such as ``dns:example.com:dmarc_no_rua``.
    key: str
    kind: Kind
    code: str
    #: The domain it is about; None for the installation as a whole.
    domain: str | None
    #: One plain sentence, with the concrete values.
    title: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Outcome:
    """What one reconciliation changed."""

    opened: list[Alert] = field(default_factory=list)
    reopened: list[Alert] = field(default_factory=list)
    resolved: list[Alert] = field(default_factory=list)


async def reconcile(db: AsyncSession, conditions: Iterable[Condition], now: datetime) -> Outcome:
    """Make the alert table match ``conditions``; runs in the caller's writing transaction.

    Conditions about a domain that is ignored when they are reconciled are dropped: they were
    gathered in an earlier transaction, and a domain ignored since must not have its alerts
    reopened or sent. The domains are read here, under the write lock, so no change can come in
    between.
    """
    outcome = Outcome()
    rows = list((await db.execute(select(Domain))).scalars())
    domains = {domain.name: domain.id for domain in rows}
    ignored = {domain.name for domain in rows if domain.ignored}
    wanted = {
        condition.key: condition for condition in conditions if condition.domain not in ignored
    }
    alerts = {alert.key: alert for alert in (await db.execute(select(Alert))).scalars()}

    for key, condition in wanted.items():
        alert = alerts.get(key)
        if alert is None:
            alert = Alert(
                key=key,
                kind=condition.kind,
                code=condition.code,
                domain_id=domains.get(condition.domain) if condition.domain else None,
                title=condition.title,
                details=condition.details,
                first_seen=now,
                last_seen=now,
                status="open",
            )
            db.add(alert)
            outcome.opened.append(alert)
            continue
        alert.title = condition.title
        alert.details = condition.details
        alert.kind = condition.kind
        alert.last_seen = now
        if alert.status == "resolved":
            alert.status = "open"
            alert.resolved_at = None
            alert.notified_at = None
            alert.acknowledged_by = None
            outcome.reopened.append(alert)

    for key, alert in alerts.items():
        if key not in wanted and alert.status != "resolved":
            alert.status = "resolved"
            alert.resolved_at = now
            outcome.resolved.append(alert)
    await db.flush()
    return outcome


def _line(alert: Alert) -> str:
    """One alert as a line of a notification."""
    return f"- [{alert.kind}] {alert.title}"


def compose(alerts: list[Alert], heading: str) -> str:
    """A notification's body listing ``alerts``, the most urgent first."""
    ordered = sorted(alerts, key=lambda a: (KIND_ORDER.get(a.kind, 9), a.first_seen, a.key))
    lines = [heading, ""] + [_line(alert) for alert in ordered[:MAX_LISTED]]
    if len(ordered) > MAX_LISTED:
        lines.append(f"…and {len(ordered) - MAX_LISTED} more; see the dashboard.")
    return "\n".join(lines)


@dataclass(frozen=True)
class Pending:
    """The notifications one evaluation sends, composed while the alerts were read."""

    url: str
    #: The open alerts not notified yet, and the notification listing them.
    alert_ids: list[int]
    new_body: str | None
    #: The resolutions to send; None when there are none or they are not wanted.
    resolved_body: str | None


async def pending_notifications(db: AsyncSession, outcome: Outcome) -> Pending | None:
    """What needs sending: open alerts not yet notified, and resolutions if wanted.

    Acknowledged alerts are not sent. None when notifications are off, or their URL could not be
    read (see :func:`dmarc_dashboard.appconfig.unreadable_secrets`).
    """
    config = await read_config(db)
    if not config.notify_url:
        return None
    pending = list(
        (
            await db.execute(
                select(Alert).where(Alert.status == "open", Alert.notified_at.is_(None))
            )
        ).scalars()
    )
    new_body = None
    if pending:
        count = len(pending)
        new_body = compose(pending, f"{count} new DMARC alert{'s' if count != 1 else ''}:")
    resolved = [alert for alert in outcome.resolved if alert.notified_at is not None]
    resolved_body = None
    if config.notify_resolved and resolved:
        count = len(resolved)
        resolved_body = compose(
            resolved, f"{count} DMARC alert{'s' if count != 1 else ''} resolved:"
        )
    return Pending(config.notify_url, [alert.id for alert in pending], new_body, resolved_body)


async def send(sender: Sender, pending: Pending) -> bool:
    """Send ``pending``'s notifications; whether the new alerts' one was accepted.

    Runs outside any transaction: a notification service can take seconds to answer, and the
    database's write lock must not wait for it.
    """
    accepted = False
    if pending.new_body is not None:
        accepted = await sender.send([pending.url], TITLE, pending.new_body)
        if not accepted:
            logger.warning("the notification of %d alerts was not accepted", len(pending.alert_ids))
    if pending.resolved_body is not None and not await sender.send(
        [pending.url], TITLE, pending.resolved_body
    ):
        logger.warning("the notification of resolved alerts was not accepted")
    return accepted


async def mark_notified(db: AsyncSession, alert_ids: list[int], now: datetime) -> None:
    """Record that the alerts were notified, unless something did meanwhile."""
    await db.execute(
        update(Alert)
        .where(Alert.id.in_(alert_ids), Alert.notified_at.is_(None))
        .values(notified_at=now)
    )


async def evaluate(
    sessionmaker: async_sessionmaker[AsyncSession],
    sender: Sender,
    *,
    clock: Callable[[], datetime] = utcnow,
) -> Outcome:
    """Gather the conditions that hold, reconcile the alerts with them, and notify.

    The reconciliation is one short writing transaction and the sending happens after it has
    committed, so the fetcher and the web application can write while a notification is on its
    way. Alerts are marked notified in a second short transaction once the service accepted
    them; ones it refused stay unnotified and go with the next evaluation's.
    """
    from .conditions import gather

    now = clock()
    async with session_scope(sessionmaker) as db:
        conditions = await gather(db, now)
    async with session_scope(sessionmaker, write=True) as db:
        outcome = await reconcile(db, conditions, now)
        pending = await pending_notifications(db, outcome)
    if pending is not None and await send(sender, pending):
        async with session_scope(sessionmaker, write=True) as db:
            await mark_notified(db, pending.alert_ids, now)
    if outcome.opened or outcome.reopened or outcome.resolved:
        logger.info(
            "alerts: %d opened, %d reopened, %d resolved",
            len(outcome.opened),
            len(outcome.reopened),
            len(outcome.resolved),
        )
    return outcome
