"""The settings entered in the interface: the mailbox, alerts and lookups.

Secrets go in and never come back out: the mailbox password is only said to be set, and the
notification URL is returned with its password or token hidden.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, status
from jigkit.notify import redact_url

from ...appconfig import load_config, mailbox_configured, read_config
from ...enrich import GEO_ATTRIBUTION
from ...mail.base import MailAuthError, MailError
from ...mail.imap import ImapConfig
from ...models import AppConfig, FetchRequest
from ...thresholds import describe_thresholds, validate_overrides
from ..deps import DbDep, ServicesDep, UserDep, get_user
from ..schemas import (
    AlertsIn,
    AlertsOut,
    ConnectionTestOut,
    EnrichmentIn,
    EnrichmentOut,
    FolderCountOut,
    MailboxIn,
    MailboxOut,
    NotifyTestIn,
    SettingsOut,
    ThresholdOut,
)

router = APIRouter(prefix="/settings", tags=["settings"], dependencies=[Depends(get_user)])

#: The title of the test notification.
TEST_TITLE = "DMARC Dashboard"


def mailbox_out(config: AppConfig) -> MailboxOut:
    """The mailbox settings as the interface shows them."""
    return MailboxOut(
        configured=mailbox_configured(config),
        host=config.imap_host,
        port=config.imap_port,
        security=config.imap_security,
        username=config.imap_username,
        password_set=config.imap_password is not None,
        folders=list(config.imap_folders),
        search=config.imap_search,
        after_fetch=config.after_fetch,
        after_fetch_folder=config.after_fetch_folder,
        fetch_interval_minutes=config.fetch_interval_minutes,
        fetch_since=config.fetch_since,
        status=config.mail_status,
        error=config.mail_error,
        checked_at=config.mail_checked_at,
    )


def alerts_out(config: AppConfig) -> AlertsOut:
    """The alert settings, with the notification URL's secrets hidden."""
    return AlertsOut(
        notify_url=redact_url(config.notify_url) if config.notify_url else None,
        notify_url_set=bool(config.notify_url),
        notify_resolved=config.notify_resolved,
        thresholds=[ThresholdOut(**row) for row in describe_thresholds(config.alert_thresholds)],
    )


def enrichment_out(config: AppConfig) -> EnrichmentOut:
    """Whether source addresses are looked up."""
    return EnrichmentOut(
        geoip_enabled=config.geoip_enabled,
        rdns_enabled=config.rdns_enabled,
        attribution=GEO_ATTRIBUTION,
    )


@router.get("")
async def read_settings(db: DbDep) -> SettingsOut:
    """Everything the settings page shows."""
    config = await read_config(db)
    return SettingsOut(
        mailbox=mailbox_out(config), alerts=alerts_out(config), enrichment=enrichment_out(config)
    )


def _imap_for(body: MailboxIn, config: AppConfig) -> ImapConfig:
    """The connection ``body`` describes, with the saved password when it gives none."""
    password = body.password if body.password is not None else config.imap_password
    if password is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "password_required")
    try:
        return ImapConfig(
            host=body.host.strip(),
            username=body.username.strip(),
            password=password,
            port=body.port,
            security=body.security,
            search=(body.search or "").strip() or None,
        )
    except ValueError as problem:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(problem)) from None


@router.put("/mailbox")
async def save_mailbox(body: MailboxIn, db: DbDep) -> MailboxOut:
    """Save the mailbox, and ask the fetcher to read it at once."""
    config = await load_config(db)
    imap = _imap_for(body, config)
    config.mail_source = "imap"
    config.imap_host = imap.host
    config.imap_port = imap.port
    config.imap_security = imap.security
    config.imap_username = imap.username
    config.imap_password = imap.password
    config.imap_folders = [folder.strip() for folder in body.folders if folder.strip()] or ["INBOX"]
    config.imap_search = imap.search
    config.after_fetch = body.after_fetch
    config.after_fetch_folder = (
        (body.after_fetch_folder or "").strip() or None if body.after_fetch == "move" else None
    )
    config.fetch_interval_minutes = body.fetch_interval_minutes
    config.fetch_since = body.fetch_since
    config.mail_status = None
    config.mail_error = None
    db.add(FetchRequest(kind="fetch"))
    await db.flush()
    return mailbox_out(config)


@router.post("/mailbox/test")
async def test_mailbox(body: MailboxIn, db: DbDep, services: ServicesDep) -> ConnectionTestOut:
    """Log in to the mailbox ``body`` describes and count its folders, without saving anything."""
    config = await read_config(db)
    imap = _imap_for(body, config)
    folders = [folder.strip() for folder in body.folders if folder.strip()] or ["INBOX"]

    def count() -> list[FolderCountOut]:
        with services.mailbox(imap).open() as session:
            return [
                FolderCountOut(folder=c.folder, exists=c.exists, candidates=c.candidates)
                for c in session.count(folders, body.fetch_since)
            ]

    try:
        found = await asyncio.to_thread(count)
    except MailAuthError as problem:
        return ConnectionTestOut(ok=False, auth_failed=True, problem=str(problem))
    except MailError as problem:
        return ConnectionTestOut(ok=False, problem=str(problem))
    return ConnectionTestOut(ok=all(folder.exists for folder in found), folders=found)


@router.put("/alerts")
async def save_alerts(body: AlertsIn, db: DbDep) -> AlertsOut:
    """Save where alerts go and the thresholds that raise them."""
    config = await load_config(db)
    try:
        config.alert_thresholds = validate_overrides(body.thresholds)
    except ValueError as problem:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(problem)) from None
    if body.notify_url is not None:
        config.notify_url = body.notify_url.strip() or None
    config.notify_resolved = body.notify_resolved
    await db.flush()
    return alerts_out(config)


@router.post("/alerts/test", status_code=status.HTTP_204_NO_CONTENT)
async def test_alerts(body: NotifyTestIn, user: UserDep, db: DbDep, services: ServicesDep) -> None:
    """Send a test notification to ``body``'s URL, or to the saved one."""
    url = (body.notify_url or "").strip() or (await read_config(db)).notify_url
    if not url:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "notifications_off")
    message = f"A test notification, sent by {user.name} from the settings page."
    if not await services.sender.send([url], TEST_TITLE, message):
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "notification_failed")


@router.put("/enrichment")
async def save_enrichment(body: EnrichmentIn, db: DbDep) -> EnrichmentOut:
    """Turn the country, network and name lookups of source addresses on or off."""
    config = await load_config(db)
    config.geoip_enabled = body.geoip_enabled
    config.rdns_enabled = body.rdns_enabled
    await db.flush()
    return enrichment_out(config)
