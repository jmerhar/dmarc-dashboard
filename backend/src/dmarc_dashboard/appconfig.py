"""The settings people enter in the interface, as both processes read them.

They live in one row of ``app_config`` rather than in the environment, so that whoever installs
the application configures it in the browser, and the fetcher picks a change up at its next round
without a restart.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from .mail.base import AfterFetch
from .mail.imap import ImapConfig
from .models import AppConfig

#: The only row's id.
CONFIG_ID = 1


async def read_config(db: AsyncSession) -> AppConfig:
    """The settings, or their defaults when nothing has been saved yet, for reading only.

    The defaults are not added to the session, so a read-only transaction stays one.
    """
    config = await db.get(AppConfig, CONFIG_ID)
    return config if config is not None else AppConfig(id=CONFIG_ID, **_column_defaults())


async def load_config(db: AsyncSession) -> AppConfig:
    """The settings row to change, added to the session the first time anything is saved."""
    config = await db.get(AppConfig, CONFIG_ID)
    if config is None:
        config = AppConfig(id=CONFIG_ID, **_column_defaults())
        db.add(config)
    return config


def _column_defaults() -> dict[str, Any]:
    """The columns' defaults, which SQLAlchemy would otherwise fill in only when inserting."""
    values: dict[str, Any] = {}
    for column in AppConfig.__table__.columns:
        default = column.default
        if default is not None and column.key != "id":
            values[column.key] = default.arg(None) if default.is_callable else default.arg
    return values


def mailbox_configured(config: AppConfig) -> bool:
    """Whether the fetcher has a mailbox to read."""
    return (
        config.mail_source == "imap"
        and bool(config.imap_host)
        and bool(config.imap_username)
        and config.imap_password is not None
    )


def imap_settings(config: AppConfig) -> ImapConfig:
    """The connection settings of a configured mailbox; see :func:`mailbox_configured`."""
    return ImapConfig(
        host=config.imap_host or "",
        username=config.imap_username or "",
        password=config.imap_password or "",
        port=config.imap_port,
        security="starttls" if config.imap_security == "starttls" else "tls",
        search=config.imap_search or None,
    )


def after_fetch(config: AppConfig) -> tuple[AfterFetch, str | None]:
    """What to do with a message once read, and the folder a move goes to."""
    action = AfterFetch(config.after_fetch)
    return action, config.after_fetch_folder if action is AfterFetch.MOVE else None
