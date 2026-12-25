"""Every request and response body. The interface's TypeScript types are generated from these
through the OpenAPI schema (`make openapi`), so a change here shows up there as a type error."""

from __future__ import annotations

from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Out(BaseModel):
    """A response read straight from a table's row."""

    model_config = ConfigDict(from_attributes=True)


class SetupState(BaseModel):
    """Whether the first account still has to be made."""

    required: bool


class SetupIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    login: str = Field(min_length=1, max_length=100)
    password: str = Field(max_length=200)


class LoginIn(BaseModel):
    login: str = Field(max_length=100)
    password: str = Field(max_length=200)


class Me(BaseModel):
    """The user logged in, as the interface sees them."""

    id: int
    name: str
    login: str


class MeUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class PasswordChange(BaseModel):
    current: str = Field(max_length=200)
    new: str = Field(max_length=200)


class SessionOut(Out):
    id: int
    created_at: datetime
    last_seen_at: datetime
    user_agent: str
    current: bool = False


class PasskeyOut(Out):
    id: int
    label: str
    created_at: datetime
    last_used_at: datetime | None


class PasskeyIn(BaseModel):
    """A passkey to add: the authenticator's answer, as the browser serialises it."""

    label: str = Field(min_length=1, max_length=100)
    credential: dict[str, Any]


class PasskeyLogin(BaseModel):
    credential: dict[str, Any]


class MailboxIn(BaseModel):
    """The IMAP mailbox reports are read from."""

    host: str = Field(min_length=1, max_length=255)
    port: int = Field(993, ge=1, le=65535)
    security: Literal["tls", "starttls"] = "tls"
    username: str = Field(min_length=1, max_length=255)
    #: None keeps the password already saved.
    password: str | None = Field(None, max_length=500)
    folders: list[Annotated[str, Field(min_length=1, max_length=255)]] = Field(
        default_factory=lambda: ["INBOX"], min_length=1, max_length=20
    )
    search: str | None = Field(None, max_length=500)
    after_fetch: Literal["leave", "read", "move"] = "leave"
    after_fetch_folder: str | None = Field(None, max_length=255)
    fetch_interval_minutes: int = Field(30, ge=5, le=1440)
    fetch_since: date | None = None

    @model_validator(mode="after")
    def _move_needs_a_folder(self) -> MailboxIn:
        if self.after_fetch == "move" and not (self.after_fetch_folder or "").strip():
            raise ValueError("moving messages needs a folder to move them to")
        return self


class MailboxOut(BaseModel):
    """The mailbox as saved, without its password, and how it answered last."""

    configured: bool
    host: str | None
    port: int
    security: str
    username: str | None
    password_set: bool
    #: A password is saved but could not be decrypted, because the key file changed; the
    #: mailbox counts as not configured until it is entered again.
    password_unreadable: bool
    folders: list[str]
    search: str | None
    after_fetch: str
    after_fetch_folder: str | None
    fetch_interval_minutes: int
    fetch_since: date | None
    #: ``password_unreadable`` while the saved password cannot be decrypted; otherwise ``ok``,
    #: ``auth_failed`` or ``error`` after the last fetch, and None before the first.
    status: str | None
    error: str | None
    checked_at: datetime | None


class FolderCountOut(BaseModel):
    folder: str
    exists: bool
    candidates: int
    #: The folder messages are moved to after fetching, checked so that a move cannot fail.
    target: bool = False


class ConnectionTestOut(BaseModel):
    """What a connection test found: the folders, or why it could not log in."""

    ok: bool
    auth_failed: bool = False
    problem: str | None = None
    folders: list[FolderCountOut] = Field(default_factory=list)


class AlertsIn(BaseModel):
    """Where alerts go, and when they are raised."""

    #: An Apprise URL; None keeps the saved one, an empty string removes it.
    notify_url: str | None = Field(None, max_length=2000)
    notify_resolved: bool = False
    #: Overrides of the alert thresholds, by name; a name left out takes its default.
    thresholds: dict[str, float] = Field(default_factory=dict)


class ThresholdOut(BaseModel):
    name: str
    label: str
    value: float
    default: float
    minimum: float
    maximum: float
    #: Whether only whole numbers make sense.
    integer: bool


class AlertsOut(BaseModel):
    #: The saved URL with its password or token hidden.
    notify_url: str | None
    notify_url_set: bool
    #: A URL is saved but could not be decrypted, because the key file changed; no notification
    #: is sent until it is entered again.
    notify_url_unreadable: bool
    notify_resolved: bool
    thresholds: list[ThresholdOut]


class NotifyTestIn(BaseModel):
    #: The URL to try; None tries the saved one.
    notify_url: str | None = Field(None, max_length=2000)


class EnrichmentIn(BaseModel):
    geoip_enabled: bool
    rdns_enabled: bool


class EnrichmentOut(EnrichmentIn):
    attribution: str


class SettingsOut(BaseModel):
    mailbox: MailboxOut
    alerts: AlertsOut
    enrichment: EnrichmentOut
