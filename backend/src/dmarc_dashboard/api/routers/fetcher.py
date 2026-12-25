"""The fetcher as the interface sees it: how its rounds went, and asking it to work now.

The fetcher is another process; the interface reaches it only through the database, by adding a
request it picks up within seconds.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel
from sqlalchemy import select

from ...appconfig import mailbox_configured, read_config, unreadable_secrets
from ...models import FetchRequest, FetchRun, MailCursor, MailSeen
from ..deps import DbDep, get_user

router = APIRouter(prefix="/fetcher", tags=["fetcher"], dependencies=[Depends(get_user)])


class RunOut(BaseModel):
    id: int
    started_at: datetime
    finished_at: datetime | None
    trigger: str
    status: str
    messages: int
    reports_new: int
    reports_duplicate: int
    failures: int
    error: str | None


class MessageOut(BaseModel):
    folder: str
    uid: int
    subject: str | None
    outcome: str
    reports: int
    detail: str | None
    seen_at: datetime


class FolderOut(BaseModel):
    folder: str
    last_uid: int
    updated_at: datetime


class FetcherOut(BaseModel):
    configured: bool
    #: A password is saved but could not be decrypted, because the key file changed; the
    #: mailbox counts as not configured until it is entered again, as in the settings.
    password_unreadable: bool
    #: How the mailbox answered last: ``ok``, ``auth_failed`` or ``error``.
    mail_status: str | None
    mail_error: str | None
    mail_checked_at: datetime | None
    fetch_interval_minutes: int
    #: Requests the fetcher has not picked up yet.
    pending: list[str]
    runs: list[RunOut]
    messages: list[MessageOut]
    folders: list[FolderOut]


class RequestIn(BaseModel):
    kind: Literal["fetch", "dns"]


@router.get("")
async def fetcher_status(db: DbDep) -> FetcherOut:
    """The mailbox's state, the latest rounds, the latest messages read, and pending requests."""
    config = await read_config(db)
    runs = await db.execute(
        select(FetchRun).order_by(FetchRun.started_at.desc(), FetchRun.id.desc()).limit(20)
    )
    messages = await db.execute(
        select(MailSeen).order_by(MailSeen.seen_at.desc(), MailSeen.id.desc()).limit(50)
    )
    pending = await db.execute(
        select(FetchRequest.kind).where(FetchRequest.done_at.is_(None)).distinct()
    )
    folders = await db.execute(select(MailCursor).order_by(MailCursor.folder))
    return FetcherOut(
        configured=mailbox_configured(config),
        password_unreadable="imap_password" in await unreadable_secrets(db, config),
        mail_status=config.mail_status,
        mail_error=config.mail_error,
        mail_checked_at=config.mail_checked_at,
        fetch_interval_minutes=config.fetch_interval_minutes,
        pending=sorted(pending.scalars()),
        runs=[RunOut.model_validate(run, from_attributes=True) for run in runs.scalars()],
        messages=[MessageOut.model_validate(m, from_attributes=True) for m in messages.scalars()],
        folders=[FolderOut.model_validate(f, from_attributes=True) for f in folders.scalars()],
    )


@router.post("/requests", status_code=status.HTTP_202_ACCEPTED)
async def request_work(body: RequestIn, db: DbDep) -> None:
    """Ask the fetcher to fetch, or check DNS, at its next tick; one pending request is enough."""
    pending = await db.execute(
        select(FetchRequest.id).where(
            FetchRequest.kind == body.kind, FetchRequest.done_at.is_(None)
        )
    )
    if pending.first() is None:
        db.add(FetchRequest(kind=body.kind))
