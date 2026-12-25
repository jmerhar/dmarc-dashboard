"""The database's tables, on jigkit's declarative base.

jigkit's base names every constraint deterministically, so migrations generated on different
machines agree; ``UtcDateTime`` keeps times timezone-aware in SQLite; the session and passkey
tables take their columns from jigkit's mixins and add who they belong to.

Two processes write here: the web application (accounts, settings, alert status, sender labels,
fetch requests) and the fetcher (reports and everything derived from them).
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from jigkit.auth.passkeys import PasskeyMixin
from jigkit.auth.sessions import SessionMixin
from jigkit.crypto import EncryptedText
from jigkit.models import Base, TimestampMixin, UtcDateTime, utcnow
from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .vault import VAULT

__all__ = [
    "Alert",
    "AppConfig",
    "AuthResult",
    "Base",
    "DnsCheck",
    "Domain",
    "FetchRequest",
    "FetchRun",
    "IpInfo",
    "MailCursor",
    "MailSeen",
    "Passkey",
    "Record",
    "Report",
    "SenderLabel",
    "Session",
    "User",
    "utcnow",
]


class User(TimestampMixin, Base):
    """Someone who logs in."""

    __tablename__ = "user"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    login: Mapped[str] = mapped_column(String(100), unique=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    #: The handle their passkeys carry in place of anything that identifies them; made with the
    #: first passkey.
    webauthn_handle: Mapped[bytes | None] = mapped_column(
        LargeBinary(64), unique=True, nullable=True
    )


class Session(SessionMixin, Base):
    """A browser that is logged in."""

    __tablename__ = "session"

    user_id: Mapped[int] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)

    user: Mapped[User] = relationship(lazy="joined")


class Passkey(PasskeyMixin, Base):
    """A passkey someone logs in with instead of their password."""

    __tablename__ = "passkey"

    user_id: Mapped[int] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)

    user: Mapped[User] = relationship(lazy="joined")


class AppConfig(Base):
    """The settings entered in the interface: one row, id 1, read by both processes.

    The mailbox password and the notification URL are encrypted with the key in the data
    directory (:mod:`dmarc_dashboard.vault`). One stored under a key that is gone reads as None
    instead of failing every query on the row, so the settings stay usable and the interface can
    ask for it again (:func:`dmarc_dashboard.appconfig.unreadable_secrets`).
    """

    __tablename__ = "app_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: The kind of mailbox, ``imap``; None until the mailbox step of setup is done.
    mail_source: Mapped[str | None] = mapped_column(String(20), nullable=True)
    imap_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    imap_port: Mapped[int] = mapped_column(Integer, default=993)
    #: ``tls`` (implicit, usually port 993) or ``starttls`` (usually port 143).
    imap_security: Mapped[str] = mapped_column(String(10), default="tls")
    imap_username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    imap_password: Mapped[str | None] = mapped_column(
        EncryptedText(VAULT, on_error="none"), nullable=True
    )
    imap_folders: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["INBOX"])
    #: Extra IMAP SEARCH criteria, such as ``FROM "dmarc"``.
    imap_search: Mapped[str | None] = mapped_column(String(500), nullable=True)
    #: ``leave``, ``read`` or ``move``; see :class:`dmarc_dashboard.mail.base.AfterFetch`.
    after_fetch: Mapped[str] = mapped_column(String(10), default="leave")
    after_fetch_folder: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fetch_interval_minutes: Mapped[int] = mapped_column(Integer, default=30)
    #: Messages received before this day are not read on the first pass through a folder.
    fetch_since: Mapped[date | None] = mapped_column(Date, nullable=True)
    #: An Apprise URL; it can carry a password or token.
    notify_url: Mapped[str | None] = mapped_column(
        EncryptedText(VAULT, on_error="none"), nullable=True
    )
    notify_resolved: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Overrides of the alert thresholds' defaults, by name.
    alert_thresholds: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    geoip_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    rdns_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    #: How the mailbox answered last: ``ok``, ``auth_failed`` or ``error``; None before the first
    #: fetch.
    mail_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    mail_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    mail_checked_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow, onupdate=utcnow)


class Domain(Base):
    """A domain reports are about: the ``policy_published/domain`` of at least one report.

    Anyone can mail the reporting address, so a domain appears for whatever a report names. One
    a person ignores keeps its reports but is left out of the DNS checks, the alerts and the
    overview's cards.
    """

    __tablename__ = "domain"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    ignored: Mapped[bool] = mapped_column(Boolean, default=False)


class Report(Base):
    """One aggregate report, with the policy the receiver found for its domain."""

    __tablename__ = "report"
    __table_args__ = (UniqueConstraint("org_name", "report_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domain.id", ondelete="CASCADE"), index=True)
    org_name: Mapped[str] = mapped_column(String(255))
    org_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    extra_contact_info: Mapped[str | None] = mapped_column(String(500), nullable=True)
    report_id: Mapped[str] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    begin: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    end: Mapped[datetime] = mapped_column(UtcDateTime)
    errors: Mapped[list[str]] = mapped_column(JSON, default=list)
    adkim: Mapped[str | None] = mapped_column(String(5), nullable=True)
    aspf: Mapped[str | None] = mapped_column(String(5), nullable=True)
    p: Mapped[str | None] = mapped_column(String(20), nullable=True)
    sp: Mapped[str | None] = mapped_column(String(20), nullable=True)
    np: Mapped[str | None] = mapped_column(String(20), nullable=True)
    pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fo: Mapped[str | None] = mapped_column(String(20), nullable=True)
    testing: Mapped[str | None] = mapped_column(String(5), nullable=True)
    discovery_method: Mapped[str | None] = mapped_column(String(20), nullable=True)
    #: The archived file, relative to the data directory.
    file_path: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    #: Where it came from: ``imap:<folder>:<uidvalidity>:<uid>`` or ``import:<file name>``.
    source: Mapped[str] = mapped_column(String(500))
    imported_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)

    domain: Mapped[Domain] = relationship(lazy="joined")
    records: Mapped[list[Record]] = relationship(
        back_populates="report", cascade="all, delete-orphan", passive_deletes=True
    )


class Record(Base):
    """Messages from one source address that the receiver evaluated alike."""

    __tablename__ = "record"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[int] = mapped_column(ForeignKey("report.id", ondelete="CASCADE"), index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    count: Mapped[int] = mapped_column(Integer)
    disposition: Mapped[str] = mapped_column(String(20))
    dkim: Mapped[str | None] = mapped_column(String(20), nullable=True)
    spf: Mapped[str | None] = mapped_column(String(20), nullable=True)
    header_from: Mapped[str | None] = mapped_column(String(255), nullable=True)
    envelope_from: Mapped[str | None] = mapped_column(String(255), nullable=True)
    envelope_to: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: The receiver's policy overrides, as ``{"type": …, "comment": …}``.
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    report: Mapped[Report] = relationship(back_populates="records")
    auth_results: Mapped[list[AuthResult]] = relationship(
        cascade="all, delete-orphan", passive_deletes=True, lazy="selectin"
    )


class AuthResult(Base):
    """One SPF or DKIM check the receiver ran for a record, aligned or not."""

    __tablename__ = "auth_result"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    record_id: Mapped[int] = mapped_column(ForeignKey("record.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    #: None when the receiver sent none, as for SPF on a bounce's empty envelope sender.
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    result: Mapped[str] = mapped_column(String(20))
    selector: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scope: Mapped[str | None] = mapped_column(String(10), nullable=True)
    human_result: Mapped[str | None] = mapped_column(String(500), nullable=True)


class IpInfo(Base):
    """What is known about a source address: its name, network and country."""

    __tablename__ = "ip_info"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    ptr: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: Whether the PTR name resolves back to the address.
    ptr_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    asn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    as_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    looked_up_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)


class SenderLabel(Base):
    """What a person decided about a sender: its name, and whether its mail is theirs."""

    __tablename__ = "sender_label"

    #: The sender's key, as :func:`dmarc_dashboard.senders.identify` makes it.
    key: Mapped[str] = mapped_column(String(255), primary_key=True)
    name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    #: True for a sender that sends on the domain's behalf, False for one that must not; None
    #: when undecided.
    legitimate: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow, onupdate=utcnow)


class MailCursor(Base):
    """How far the fetcher has read a folder."""

    __tablename__ = "mail_cursor"

    folder: Mapped[str] = mapped_column(String(255), primary_key=True)
    uidvalidity: Mapped[int] = mapped_column(Integer)
    last_uid: Mapped[int] = mapped_column(Integer)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow, onupdate=utcnow)


class MailSeen(Base):
    """A message the fetcher read, and what came of it."""

    __tablename__ = "mail_seen"
    __table_args__ = (UniqueConstraint("folder", "uidvalidity", "uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    folder: Mapped[str] = mapped_column(String(255))
    uidvalidity: Mapped[int] = mapped_column(Integer)
    uid: Mapped[int] = mapped_column(Integer)
    message_id: Mapped[str | None] = mapped_column(String(500), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(500), nullable=True)
    #: ``imported``, ``duplicate``, ``no_reports`` or ``failed``.
    outcome: Mapped[str] = mapped_column(String(20))
    reports: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    seen_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow, index=True)


class FetchRun(Base):
    """One round of fetching, by the schedule, a person's request, or the command line."""

    __tablename__ = "fetch_run"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    #: ``schedule``, ``request`` or ``cli``.
    trigger: Mapped[str] = mapped_column(String(20))
    #: ``running``, ``ok``, ``failed`` or ``not_configured``.
    status: Mapped[str] = mapped_column(String(20), default="running")
    messages: Mapped[int] = mapped_column(Integer, default=0)
    reports_new: Mapped[int] = mapped_column(Integer, default=0)
    reports_duplicate: Mapped[int] = mapped_column(Integer, default=0)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class FetchRequest(Base):
    """Work the interface asked the fetcher to do now rather than on its schedule."""

    __tablename__ = "fetch_request"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: ``fetch`` or ``dns``.
    kind: Mapped[str] = mapped_column(String(20))
    requested_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    done_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True, index=True)


class DnsCheck(Base):
    """A domain's published records as one check found them, and what was wrong with them."""

    __tablename__ = "dns_check"
    __table_args__ = (Index("ix_dns_check_domain_checked", "domain_id", "checked_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domain.id", ondelete="CASCADE"))
    checked_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    #: :meth:`dmarc_dashboard.dns_checks.DomainCheck.to_dict`.
    result: Mapped[dict[str, Any]] = mapped_column(JSON)
    #: The findings for changes since the check before.
    changes: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)


class Alert(Base):
    """Something that needs attention, kept open while it lasts and notified once."""

    __tablename__ = "alert"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: Identifies the condition, so that it is raised once however often it is seen.
    key: Mapped[str] = mapped_column(String(500), unique=True)
    #: ``actionable``, ``suspicious`` or ``operational``.
    kind: Mapped[str] = mapped_column(String(20))
    code: Mapped[str] = mapped_column(String(50))
    domain_id: Mapped[int | None] = mapped_column(
        ForeignKey("domain.id", ondelete="CASCADE"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(500))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    #: ``open``, ``acknowledged`` or ``resolved``.
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    notified_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    acknowledged_by: Mapped[int | None] = mapped_column(
        ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )

    domain: Mapped[Domain | None] = relationship(lazy="joined")
