"""Alerts: the list, their counts, and acknowledging one so it stops asking for attention.

Alerts open and resolve themselves as their conditions come and go (:mod:`dmarc_dashboard.alerts`);
a person can only acknowledge one, which keeps it from being notified again while it lasts.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...models import Alert, Domain
from ..deps import DbDep, UserDep, get_user

router = APIRouter(prefix="/alerts", tags=["alerts"], dependencies=[Depends(get_user)])


class AlertOut(BaseModel):
    id: int
    kind: str
    code: str
    domain: str | None
    title: str
    details: dict[str, Any]
    status: str
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None
    notified_at: datetime | None


class AlertCounts(BaseModel):
    """Alerts by kind."""

    actionable: int
    suspicious: int
    operational: int


class AlertCountsOut(BaseModel):
    """How many alerts ask for attention, for a badge that need not fetch the list."""

    open: int
    acknowledged: int
    #: The open ones by kind.
    by_kind: AlertCounts


async def count_alerts(db: AsyncSession) -> AlertCountsOut:
    """Open and acknowledged alerts on followed domains, and installation-wide ones.

    Alerts on an ignored domain are left out: ignoring resolves them, and the overview, which
    leaves the domain out, counts the same way.
    """
    rows = await db.execute(
        select(Alert.status, Alert.kind, func.count())
        .outerjoin(Domain, Domain.id == Alert.domain_id)
        .where(
            Alert.status.in_(("open", "acknowledged")),
            or_(Domain.id.is_(None), Domain.ignored.is_(False)),
        )
        .group_by(Alert.status, Alert.kind)
    )
    totals = {"open": 0, "acknowledged": 0}
    kinds: dict[str, int] = {}
    for state, kind, count in rows.all():
        totals[state] += count
        if state == "open":
            kinds[kind] = count
    return AlertCountsOut(
        open=totals["open"],
        acknowledged=totals["acknowledged"],
        by_kind=AlertCounts(
            actionable=kinds.get("actionable", 0),
            suspicious=kinds.get("suspicious", 0),
            operational=kinds.get("operational", 0),
        ),
    )


def alert_out(alert: Alert) -> AlertOut:
    """An alert as the interface shows it."""
    return AlertOut(
        id=alert.id,
        kind=alert.kind,
        code=alert.code,
        domain=alert.domain.name if alert.domain else None,
        title=alert.title,
        details=alert.details,
        status=alert.status,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        resolved_at=alert.resolved_at,
        notified_at=alert.notified_at,
    )


@router.get("")
async def list_alerts(
    db: DbDep, show: Literal["active", "resolved", "all"] = "active", limit: int = 200
) -> list[AlertOut]:
    """Open and acknowledged alerts by default; resolved ones, or all, when asked."""
    query = select(Alert)
    if show == "active":
        query = query.where(Alert.status != "resolved")
    elif show == "resolved":
        query = query.where(Alert.status == "resolved")
    query = query.order_by(Alert.last_seen.desc(), Alert.id.desc()).limit(max(1, min(limit, 1000)))
    return [alert_out(alert) for alert in (await db.execute(query)).scalars()]


@router.get("/counts")
async def alert_counts(db: DbDep) -> AlertCountsOut:
    """How many alerts are open and acknowledged, and the open ones by kind."""
    return await count_alerts(db)


async def _alert(db: DbDep, alert_id: int) -> Alert:
    """The alert, or 404."""
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not_found")
    return alert


@router.post("/{alert_id}/acknowledge")
async def acknowledge(alert_id: int, db: DbDep, user: UserDep) -> AlertOut:
    """Acknowledge an open alert; a resolved one stays resolved."""
    alert = await _alert(db, alert_id)
    if alert.status == "resolved":
        raise HTTPException(status.HTTP_409_CONFLICT, "resolved")
    alert.status = "acknowledged"
    alert.acknowledged_by = user.id
    await db.flush()
    return alert_out(alert)


@router.post("/{alert_id}/unacknowledge")
async def unacknowledge(alert_id: int, db: DbDep) -> AlertOut:
    """Open an acknowledged alert again; it is notified next only if it never was before."""
    alert = await _alert(db, alert_id)
    if alert.status == "acknowledged":
        alert.status = "open"
        alert.acknowledged_by = None
        await db.flush()
    return alert_out(alert)
