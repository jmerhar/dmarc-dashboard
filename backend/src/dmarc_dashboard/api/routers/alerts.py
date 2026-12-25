"""Alerts: the list, and acknowledging one so it stops asking for attention.

Alerts open and resolve themselves as their conditions come and go (:mod:`dmarc_dashboard.alerts`);
a person can only acknowledge one, which keeps it from being notified again while it lasts.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select

from ...models import Alert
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
