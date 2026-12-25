"""Reconciling the alert table with the conditions that hold, and notifying."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from jigkit.db import session_scope
from jigkit.models import utcnow
from jigkit.notify import Sender
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ..appconfig import load_config
from ..models import Alert, Domain

logger = logging.getLogger(__name__)

type Kind = Literal["actionable", "suspicious", "operational"]

#: The order alerts are listed in a notification: what to fix first.
KIND_ORDER: dict[str, int] = {"actionable": 0, "suspicious": 1, "operational": 2}
#: The notification's title.
TITLE = "DMARC Dashboard"
#: Alerts listed in one notification before the rest are summed up.
MAX_LISTED = 15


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
    """Make the alert table match ``conditions``; runs in the caller's writing transaction."""
    outcome = Outcome()
    wanted = {condition.key: condition for condition in conditions}
    domains = {domain.name: domain.id for domain in (await db.execute(select(Domain))).scalars()}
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


async def notify(db: AsyncSession, sender: Sender, outcome: Outcome, now: datetime) -> None:
    """Send what needs sending: open alerts not yet notified, and resolutions if wanted.

    Acknowledged alerts are not sent. An alert whose notification fails stays unnotified and is
    sent with the next evaluation's.
    """
    config = await load_config(db)
    if not config.notify_url:
        return
    pending = list(
        (
            await db.execute(
                select(Alert).where(Alert.status == "open", Alert.notified_at.is_(None))
            )
        ).scalars()
    )
    if pending:
        count = len(pending)
        heading = f"{count} new DMARC alert{'s' if count != 1 else ''}:"
        if await sender.send([config.notify_url], TITLE, compose(pending, heading)):
            for alert in pending:
                alert.notified_at = now
        else:
            logger.warning("the notification of %d alerts was not accepted", count)
    resolved = [alert for alert in outcome.resolved if alert.notified_at is not None]
    if config.notify_resolved and resolved:
        count = len(resolved)
        heading = f"{count} DMARC alert{'s' if count != 1 else ''} resolved:"
        if not await sender.send([config.notify_url], TITLE, compose(resolved, heading)):
            logger.warning("the notification of %d resolved alerts was not accepted", count)


async def evaluate(
    sessionmaker: async_sessionmaker[AsyncSession],
    sender: Sender,
    *,
    clock: Callable[[], datetime] = utcnow,
) -> Outcome:
    """Gather the conditions that hold, reconcile the alerts with them, and notify."""
    from .conditions import gather

    now = clock()
    async with session_scope(sessionmaker) as db:
        conditions = await gather(db, now)
    async with session_scope(sessionmaker, write=True) as db:
        outcome = await reconcile(db, conditions, now)
        await notify(db, sender, outcome, now)
    if outcome.opened or outcome.reopened or outcome.resolved:
        logger.info(
            "alerts: %d opened, %d reopened, %d resolved",
            len(outcome.opened),
            len(outcome.reopened),
            len(outcome.resolved),
        )
    return outcome
