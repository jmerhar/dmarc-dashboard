"""The settings entered in the interface: the mailbox, alerts and lookups.

Secrets go in and never come back out: the mailbox password is only said to be set, and the
notification URL is returned with its password or token hidden. A secret that could not be
decrypted, because the key file was lost or replaced, is said to be unreadable so that it is
entered again.

The saved password is only ever sent to the server it was saved for: a test or save that names
another host, port, security or account has to give the password again.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, status
from jigkit.notify import redact_url
from sqlalchemy import delete
from sqlalchemy.orm.attributes import flag_modified

from ...appconfig import load_config, mailbox_configured, read_config, unreadable_secrets
from ...enrich import GEO_ATTRIBUTION
from ...mail.base import MailAuthError, MailError
from ...mail.imap import ImapConfig
from ...models import AppConfig, FetchRequest, MailCursor
from ...thresholds import describe_thresholds, validate_overrides
from ..deps import DbDep, ServicesDep, UserDep, get_user, read_only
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


#: The mailbox status shown while the saved password cannot be decrypted.
PASSWORD_UNREADABLE = "password_unreadable"


def mailbox_out(config: AppConfig, unreadable: set[str]) -> MailboxOut:
    """The mailbox settings as the interface shows them; see :func:`unreadable_secrets`."""
    lost = "imap_password" in unreadable
    return MailboxOut(
        configured=mailbox_configured(config),
        host=config.imap_host,
        port=config.imap_port,
        security=config.imap_security,
        username=config.imap_username,
        password_set=bool(config.imap_password),
        password_unreadable=lost,
        folders=list(config.imap_folders),
        search=config.imap_search,
        after_fetch=config.after_fetch,
        after_fetch_folder=config.after_fetch_folder,
        fetch_interval_minutes=config.fetch_interval_minutes,
        fetch_since=config.fetch_since,
        status=PASSWORD_UNREADABLE if lost else config.mail_status,
        error=(
            "The saved password could not be decrypted, because the key file changed; enter it "
            "again."
            if lost
            else config.mail_error
        ),
        checked_at=config.mail_checked_at,
    )


def alerts_out(config: AppConfig, unreadable: set[str]) -> AlertsOut:
    """The alert settings, with the notification URL's secrets hidden."""
    return AlertsOut(
        notify_url=redact_url(config.notify_url) if config.notify_url else None,
        notify_url_set=bool(config.notify_url),
        notify_url_unreadable="notify_url" in unreadable,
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
    unreadable = await unreadable_secrets(db, config)
    return SettingsOut(
        mailbox=mailbox_out(config, unreadable),
        alerts=alerts_out(config, unreadable),
        enrichment=enrichment_out(config),
    )


def _same_server(body: MailboxIn, config: AppConfig) -> bool:
    """Whether ``body`` names the server and account the saved password belongs to."""
    return (
        body.host.strip().lower() == (config.imap_host or "").lower()
        and body.port == config.imap_port
        and body.security == config.imap_security
        and body.username.strip() == config.imap_username
    )


def _imap_for(body: MailboxIn, config: AppConfig) -> ImapConfig:
    """The connection ``body`` describes, with the saved password when it gives none.

    The saved password is used only for the server and account it was saved for, so that a
    request cannot have it sent anywhere else; otherwise, or when none is saved or it is
    unreadable, the request is refused with ``password_required``.
    """
    if body.password is not None:
        password = body.password
    elif config.imap_password and _same_server(body, config):
        password = config.imap_password
    else:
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
    """Save the mailbox, and ask the fetcher to read it at once.

    A different server or account is another mailbox, so how far the old one's folders were read
    is forgotten, and the new one is read from its start date.
    """
    config = await load_config(db)
    imap = _imap_for(body, config)
    if (config.imap_host or "").lower() != imap.host.lower() or config.imap_username != (
        imap.username
    ):
        await db.execute(delete(MailCursor))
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
    return mailbox_out(config, await unreadable_secrets(db, config))


@router.post("/mailbox/test")
@read_only
async def test_mailbox(body: MailboxIn, db: DbDep, services: ServicesDep) -> ConnectionTestOut:
    """Log in to the mailbox ``body`` describes and count its folders, without saving anything.

    With messages moved after fetching, the folder they go to is checked too and flagged as the
    target.
    """
    config = await read_config(db)
    imap = _imap_for(body, config)
    folders = [folder.strip() for folder in body.folders if folder.strip()] or ["INBOX"]
    target = (body.after_fetch_folder or "").strip() if body.after_fetch == "move" else ""
    checked = folders + [target] if target and target not in folders else folders

    def count() -> list[FolderCountOut]:
        with services.mailbox(imap).open() as session:
            return [
                FolderCountOut(
                    folder=c.folder,
                    exists=c.exists,
                    candidates=c.candidates,
                    target=c.folder == target,
                )
                for c in session.count(checked, body.fetch_since)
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
        # An unreadable stored URL loads as None, so assigning None is no change to SQLAlchemy;
        # marking it makes the clearing write NULL over the ciphertext.
        flag_modified(config, "notify_url")
    config.notify_resolved = body.notify_resolved
    await db.flush()
    return alerts_out(config, await unreadable_secrets(db, config))


@router.post("/alerts/test", status_code=status.HTTP_204_NO_CONTENT)
@read_only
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
