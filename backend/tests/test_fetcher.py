"""The companion service: fetching mail, DNS checks, lookups, alerts, and its loop.

Each test runs the real service against a SQLite database in its own data directory. The
mailbox, the DNS and reverse-DNS resolvers and the geolocation download are stand-ins that answer
from memory and record what they were asked, so nothing reaches the network.
"""

from __future__ import annotations

import asyncio
import gzip
import io
import logging
import os
import signal
import time
import zipfile
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.testing.notify import RecordingSender
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from test_enrich import ASN_ENTRIES, COUNTRY_ENTRIES, write_mmdb

from dmarc_dashboard import dns_checks, enrich, fetcher
from dmarc_dashboard.appconfig import load_config, read_config
from dmarc_dashboard.config import Settings
from dmarc_dashboard.fetcher import Fetcher, heartbeat_is_fresh
from dmarc_dashboard.ingest import store as store_module
from dmarc_dashboard.ingest.extract import open_report
from dmarc_dashboard.ingest.pipeline import ingest
from dmarc_dashboard.mail.base import (
    AfterFetch,
    Cursor,
    MailAuthError,
    MailError,
    MailMessage,
    MessageKey,
)
from dmarc_dashboard.mail.imap import ImapConfig
from dmarc_dashboard.models import (
    AuthResult,
    Base,
    DnsCheck,
    Domain,
    FetchRequest,
    FetchRun,
    IpInfo,
    MailCursor,
    MailSeen,
    Record,
    Report,
)
from dmarc_dashboard.vault import load_vault

pytestmark = pytest.mark.usefixtures("no_network")

FIXTURES = Path(__file__).parent / "fixtures" / "reports"
ALEMBIC = Path(__file__).parents[1] / "alembic"
#: A week after the fixture reports' period, so their DKIM selectors count as recent.
NOW = datetime(2023, 11, 20, 12, 0, tzinfo=UTC)
UIDVALIDITY = 7


# --- Reports and messages --------------------------------------------------------------------


def report_xml(name: str, *, domain: str | None = None, report_id: str | None = None) -> bytes:
    """A fixture report, optionally about another domain or under another report id."""
    text = (FIXTURES / f"{name}.xml").read_text()
    if domain is not None:
        text = text.replace("Example.COM.", domain).replace(
            "<domain>example.com</domain>", f"<domain>{domain}</domain>"
        )
    if report_id is not None:
        text = text.replace("12345678901234567890", report_id)
    return text.encode()


def gzipped(name: str, **changes: str) -> tuple[str, bytes]:
    """A fixture report as a gzipped attachment."""
    return f"{name}.xml.gz", gzip.compress(report_xml(name, **changes), mtime=0)


def zipped(name: str) -> tuple[str, bytes]:
    """A fixture report as a zipped attachment."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"{name}.xml", report_xml(name))
    return f"{name}.zip", buffer.getvalue()


def mail(
    uid: int,
    *attachments: tuple[str, bytes],
    folder: str = "INBOX",
    uidvalidity: int = UIDVALIDITY,
    subject: str | None = "Report domain: example.com",
    message_id: bool = True,
) -> MailMessage:
    """A message at ``uid`` carrying ``attachments`` as application/octet-stream parts."""
    message = EmailMessage()
    message["From"] = "noreply-dmarc@example.net"
    message["To"] = "dmarc@example.com"
    if subject is not None:
        message["Subject"] = subject
    if message_id:
        message["Message-ID"] = f"<{uid}.{uidvalidity}@example.net>"
    message.set_content("This is an aggregate report.")
    for filename, data in attachments:
        message.add_attachment(
            data, maintype="application", subtype="octet-stream", filename=filename
        )
    return MailMessage(MessageKey(folder, uidvalidity, uid), message.as_bytes())


# --- Stand-ins -------------------------------------------------------------------------------


@dataclass
class FakeMailbox:
    """A mailbox in memory, usable as the fetcher's ``mailbox`` factory.

    ``folders`` holds each folder's messages oldest first; a folder is read past the cursor the
    fetcher passes, as a server would. ``fail_after`` raises ``error`` once that many messages
    have been handed out in the round, and ``open_error`` refuses the connection.
    """

    folders: dict[str, list[MailMessage]] = field(default_factory=dict)
    error: BaseException | None = None
    fail_after: int | None = None
    open_error: BaseException | None = None
    configs: list[ImapConfig] = field(default_factory=list)
    reads: list[tuple[str, Cursor | None, date | None]] = field(default_factory=list)
    actions: list[tuple[MessageKey, AfterFetch, str | None]] = field(default_factory=list)

    def __call__(self, config: ImapConfig) -> FakeMailbox:
        """Open the mailbox for ``config``, as :class:`ImapSource` is constructed."""
        self.configs.append(config)
        return self

    @contextmanager
    def open(self) -> Iterator[FakeMailbox]:
        """Connect, or refuse with ``open_error``."""
        if self.open_error is not None:
            raise self.open_error
        yield self

    def new_messages(
        self, folder: str, cursor: Cursor | None, since: date | None
    ) -> Iterator[MailMessage]:
        """The folder's messages past ``cursor``."""
        self.reads.append((folder, cursor, since))
        for message in self.folders.get(folder, []):
            key = message.key
            if cursor and cursor.uidvalidity == key.uidvalidity and key.uid <= cursor.last_uid:
                continue
            if self.fail_after is not None and self._handed >= self.fail_after:
                assert self.error is not None
                raise self.error
            self._handed += 1
            yield message

    def after_fetch(self, key: MessageKey, action: AfterFetch, target: str | None) -> None:
        """Record what the fetcher asked to be done with a message."""
        self.actions.append((key, action, target))

    def __post_init__(self) -> None:
        """Start the count of handed-out messages."""
        self._handed = 0


@dataclass
class FakeDns:
    """A :class:`dns_checks.Resolver` answering from dicts; names in ``failing`` fail."""

    txt_records: dict[str, list[str]] = field(default_factory=dict)
    failing: set[str] = field(default_factory=set)
    asked: list[str] = field(default_factory=list)

    async def txt(self, name: str) -> list[str]:
        """The TXT records at ``name``."""
        self.asked.append(name)
        if name in self.failing:
            raise dns_checks.DnsLookupError(f"TXT lookup of {name} failed")
        return self.txt_records.get(name, [])

    async def mx(self, name: str) -> list[str]:
        """No mail exchangers anywhere."""
        self.asked.append(f"MX {name}")
        return []

    async def addresses(self, name: str) -> list[str]:
        """No addresses anywhere."""
        return []


@dataclass
class FakePtr:
    """An :class:`enrich.Resolver` answering from dicts, recording the PTR questions."""

    names: dict[str, list[str]] = field(default_factory=dict)
    forward: dict[str, list[str]] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)

    async def ptr(self, ip: str) -> list[str]:
        """The PTR names of ``ip``."""
        self.asked.append(ip)
        return self.names.get(ip, [])

    async def addresses(self, name: str, *, ipv6: bool) -> list[str]:
        """The addresses ``name`` resolves to."""
        return self.forward.get(name, [])


@dataclass
class FakeDownload:
    """An :data:`enrich.HttpGet` serving ``bodies`` by URL and 404 for the rest."""

    bodies: dict[str, bytes] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)

    async def __call__(self, url: str) -> bytes | None:
        """The body at ``url``, or None as for a 404."""
        self.asked.append(url)
        return self.bodies.get(url)


@dataclass
class Clock:
    """A settable clock."""

    now: datetime = NOW

    def __call__(self) -> datetime:
        """The current time."""
        return self.now


@dataclass
class RecordingHook:
    """An alert hook that counts its calls and keeps what it was given."""

    calls: list[tuple[Any, Any]] = field(default_factory=list)

    async def __call__(self, sessionmaker: Any, sender: Any) -> None:
        """Record one evaluation."""
        self.calls.append((sessionmaker, sender))


# --- Fixtures --------------------------------------------------------------------------------


@pytest.fixture
def settings(data_dir: Path) -> Settings:
    """Settings in the throwaway directory, with the migrations found from any working directory."""
    return Settings(data_dir=data_dir, static_dir=None, alembic_dir=ALEMBIC)


@pytest.fixture
async def engine(settings: Settings) -> AsyncIterator[AsyncEngine]:
    """The settings' database, with the schema built from the models and the vault loaded."""
    load_vault(settings.data_dir)
    engine = create_engine(settings.resolved_database_url)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest.fixture
def sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Sessions on the test database."""
    return create_sessionmaker(engine)


@pytest.fixture
def mailbox() -> FakeMailbox:
    """An empty mailbox."""
    return FakeMailbox()


@pytest.fixture
def clock() -> Clock:
    """A clock standing at :data:`NOW`."""
    return Clock()


@pytest.fixture
def hook() -> RecordingHook:
    """A recording alert hook."""
    return RecordingHook()


@pytest.fixture
def service(
    settings: Settings,
    sessionmaker: async_sessionmaker[AsyncSession],
    mailbox: FakeMailbox,
    clock: Clock,
    hook: RecordingHook,
    tmp_path: Path,
) -> Fetcher:
    """A fetcher wired to the stand-ins."""
    return Fetcher(
        settings,
        sessionmaker,
        mailbox=mailbox,
        dns_resolver=FakeDns(),
        ptr_resolver=FakePtr(),
        sender=RecordingSender(),
        alerts=hook,
        http_get=FakeDownload(),
        clock=clock,
        heartbeat=tmp_path / "heartbeat",
    )


async def configure(sessionmaker: async_sessionmaker[AsyncSession], **values: Any) -> None:
    """Save a working mailbox configuration, with ``values`` changed."""
    settings: dict[str, Any] = {
        "mail_source": "imap",
        "imap_host": "imap.example.com",
        "imap_username": "dmarc@example.com",
        "imap_password": "hunter2",
    } | values
    async with session_scope(sessionmaker, write=True) as db:
        config = await load_config(db)
        for name, value in settings.items():
            setattr(config, name, value)


async def rows[T](
    sessionmaker: async_sessionmaker[AsyncSession], model: type[T], *order
) -> list[T]:
    """Every row of ``model``, in ``order``."""
    async with session_scope(sessionmaker) as db:
        return list((await db.execute(select(model).order_by(*order))).scalars())


async def add(sessionmaker: async_sessionmaker[AsyncSession], *objects: Any) -> None:
    """Insert ``objects`` in one transaction."""
    async with session_scope(sessionmaker, write=True) as db:
        db.add_all(objects)


async def store(
    sessionmaker: async_sessionmaker[AsyncSession], data_dir: Path, name: str, **changes: str
) -> None:
    """Keep a fixture report as an import would."""
    filename, data = gzipped(name, **changes)
    await ingest(sessionmaker, data_dir, open_report(filename, data), f"import:{filename}")


async def cursors(sessionmaker: async_sessionmaker[AsyncSession]) -> dict[str, tuple[int, int]]:
    """Each folder's cursor as (uidvalidity, last uid)."""
    found = await rows(sessionmaker, MailCursor)
    return {row.folder: (row.uidvalidity, row.last_uid) for row in found}


async def seen(sessionmaker: async_sessionmaker[AsyncSession]) -> dict[int, MailSeen]:
    """The recorded messages by UID."""
    return {row.uid: row for row in await rows(sessionmaker, MailSeen, MailSeen.id)}


# --- Fetching --------------------------------------------------------------------------------


async def test_a_first_round_reads_each_folder_from_the_start(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, settings: Settings
) -> None:
    await configure(
        sessionmaker,
        imap_folders=["INBOX", "DMARC"],
        fetch_since=date(2023, 11, 1),
        imap_port=143,
        imap_security="starttls",
        imap_search='FROM "dmarc"',
    )
    mailbox.folders = {
        "INBOX": [mail(3, gzipped("rfc7489"))],
        "DMARC": [mail(5, zipped("ses"), folder="DMARC")],
    }

    run = await service.fetch("schedule")

    assert (run.status, run.error, run.trigger) == ("ok", None, "schedule")
    assert (run.messages, run.reports_new, run.reports_duplicate, run.failures) == (2, 2, 0, 0)
    assert (run.started_at, run.finished_at) == (NOW, NOW)
    assert mailbox.configs == [
        ImapConfig(
            host="imap.example.com",
            username="dmarc@example.com",
            password="hunter2",
            port=143,
            security="starttls",
            search='FROM "dmarc"',
        )
    ]
    assert mailbox.reads == [
        ("INBOX", None, date(2023, 11, 1)),
        ("DMARC", None, date(2023, 11, 1)),
    ]
    assert await cursors(sessionmaker) == {"INBOX": (7, 3), "DMARC": (7, 5)}
    records = await seen(sessionmaker)
    assert {uid: (row.folder, row.outcome, row.reports) for uid, row in records.items()} == {
        3: ("INBOX", "imported", 1),
        5: ("DMARC", "imported", 1),
    }
    assert records[3].message_id == "<3.7@example.net>"
    assert records[3].subject == "Report domain: example.com"
    assert records[3].detail is None
    assert records[3].seen_at == NOW
    sources = {report.org_name: report.source for report in await rows(sessionmaker, Report)}
    assert sources == {"example.net": "imap:INBOX:7:3", "Example SES": "imap:DMARC:7:5"}
    assert mailbox.actions == []
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert (config.mail_status, config.mail_error, config.mail_checked_at) == ("ok", None, NOW)
    stored = await rows(sessionmaker, FetchRun)
    assert [(r.id, r.status, r.messages, r.reports_new) for r in stored] == [(run.id, "ok", 2, 2)]


async def test_a_later_round_reads_past_the_cursor_and_never_moves_it_back(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker)
    await add(sessionmaker, MailCursor(folder="INBOX", uidvalidity=7, last_uid=10))
    # A server may hand out an older UID than the cursor; the cursor keeps the highest.
    mailbox.folders = {
        "INBOX": [mail(12, gzipped("rfc7489")), mail(11, gzipped("ses"))],
    }

    run = await service.fetch("schedule")

    assert mailbox.reads == [("INBOX", Cursor(7, 10), None)]
    assert run.messages == 2
    assert await cursors(sessionmaker) == {"INBOX": (7, 12)}


async def test_a_round_that_fails_part_way_resumes_after_the_last_stored_message(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489")), mail(4, gzipped("ses"))]}
    mailbox.fail_after, mailbox.error = 1, MailError("connection reset by the server")

    run = await service.fetch("schedule")

    assert (run.status, run.error) == ("failed", "connection reset by the server")
    assert (run.messages, run.reports_new) == (1, 1)
    assert await cursors(sessionmaker) == {"INBOX": (7, 3)}
    assert set(await seen(sessionmaker)) == {3}
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert (config.mail_status, config.mail_error) == ("error", "connection reset by the server")

    mailbox.fail_after = None
    resumed = await service.fetch("schedule")

    assert mailbox.reads[-1] == ("INBOX", Cursor(7, 3), None)
    assert (resumed.status, resumed.messages, resumed.reports_new) == ("ok", 1, 1)
    assert await cursors(sessionmaker) == {"INBOX": (7, 4)}
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert (config.mail_status, config.mail_error) == ("ok", None)


async def test_a_new_uidvalidity_replaces_the_folders_cursor(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker)
    await add(sessionmaker, MailCursor(folder="INBOX", uidvalidity=5, last_uid=40))
    mailbox.folders = {"INBOX": [mail(2, gzipped("rfc7489"), uidvalidity=9)]}

    await service.fetch("schedule")

    assert mailbox.reads == [("INBOX", Cursor(5, 40), None)]
    assert await cursors(sessionmaker) == {"INBOX": (9, 2)}
    assert (await rows(sessionmaker, Report))[0].source == "imap:INBOX:9:2"


async def test_a_message_seen_again_updates_its_record(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489"))]}
    await service.fetch("schedule")
    # The folder is read from the start again, as after its cursor was lost.
    async with session_scope(sessionmaker, write=True) as db:
        await db.delete(await db.get(MailCursor, "INBOX"))

    await service.fetch("schedule")

    records = await rows(sessionmaker, MailSeen)
    assert [(row.uid, row.outcome, row.reports) for row in records] == [(3, "duplicate", 1)]


async def test_messages_without_reports_are_recorded_and_left_alone(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="move", after_fetch_folder="Done")
    mailbox.folders = {
        "INBOX": [
            mail(3, subject=None, message_id=False),
            mail(4, ("invoice.pdf", b"%PDF-1.7 not a report")),
            mail(5, gzipped("rfc7489")),
        ]
    }

    run = await service.fetch("schedule")

    records = await seen(sessionmaker)
    assert {uid: (row.outcome, row.reports) for uid, row in records.items()} == {
        3: ("no_reports", 0),
        4: ("no_reports", 0),
        5: ("imported", 1),
    }
    assert (records[3].subject, records[3].message_id) == (None, None)
    assert mailbox.actions == [(MessageKey("INBOX", 7, 5), AfterFetch.MOVE, "Done")]
    assert (run.status, run.messages, run.failures) == ("ok", 3, 0)
    assert await cursors(sessionmaker) == {"INBOX": (7, 5)}


async def test_a_message_whose_report_cannot_be_read_is_failed_and_left_alone(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="read")
    mailbox.folders = {
        "INBOX": [
            mail(3, ("notes.xml", b"<notes>not a report</notes>")),
            # A readable report beside an unreadable one still leaves the message for a person.
            mail(4, gzipped("ses"), ("broken.xml", b"<feedback></feedback>")),
        ]
    }

    run = await service.fetch("schedule")

    records = await seen(sessionmaker)
    assert {uid: (row.outcome, row.reports) for uid, row in records.items()} == {
        3: ("failed", 0),
        4: ("failed", 1),
    }
    assert records[3].detail is not None
    assert records[3].detail.startswith("notes.xml: ")
    assert records[4].detail is not None
    assert records[4].detail.startswith("broken.xml: ")
    assert mailbox.actions == []
    assert (run.status, run.reports_new, run.failures) == ("ok", 1, 2)


async def test_an_attachment_that_does_not_decompress_counts_as_no_report(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    # Extraction skips a candidate that does not open, so the message carries no report files
    # at all: it is recorded as having none, with the reason, and is not acted on.
    await configure(sessionmaker, after_fetch="read")
    mailbox.folders = {"INBOX": [mail(3, ("report.xml.gz", b"\x1f\x8b truncated"))]}

    run = await service.fetch("schedule")

    record = (await seen(sessionmaker))[3]
    assert record.outcome == "no_reports"
    assert record.detail.startswith("skipped report.xml.gz: ")
    assert (run.failures, mailbox.actions) == (0, [])


async def test_duplicates_are_counted_and_acted_on(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="read")
    mailbox.folders = {
        "INBOX": [
            mail(3, gzipped("rfc7489")),
            mail(4, gzipped("rfc7489")),
            mail(5, gzipped("ses"), gzipped("ses")),
        ]
    }

    run = await service.fetch("request")

    assert (run.reports_new, run.reports_duplicate, run.trigger) == (2, 2, "request")
    records = await seen(sessionmaker)
    assert {uid: (row.outcome, row.reports) for uid, row in records.items()} == {
        3: ("imported", 1),
        4: ("duplicate", 1),
        5: ("imported", 2),
    }
    assert [key.uid for key, _, _ in mailbox.actions] == [3, 4, 5]


@pytest.mark.parametrize(
    ("action", "folder", "expected"),
    [
        ("read", "Done", (AfterFetch.MARK_READ, None)),
        ("move", "Done", (AfterFetch.MOVE, "Done")),
    ],
)
async def test_the_after_fetch_action_is_passed_with_its_target(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, action: str, folder: str, expected
) -> None:
    await configure(sessionmaker, after_fetch=action, after_fetch_folder=folder)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489"))]}

    await service.fetch("schedule")

    assert mailbox.actions == [(MessageKey("INBOX", 7, 3), *expected)]


async def test_refused_credentials_mark_the_mailbox_auth_failed(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker)
    mailbox.open_error = MailAuthError("imap.example.com refused the login")

    run = await service.fetch("schedule")

    assert (run.status, run.error, run.messages) == (
        "failed",
        "imap.example.com refused the login",
        0,
    )
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert (config.mail_status, config.mail_error) == (
        "auth_failed",
        "imap.example.com refused the login",
    )


async def test_an_unexpected_error_fails_the_round_without_raising(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, caplog: pytest.LogCaptureFixture
) -> None:
    await configure(sessionmaker)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489"))]}
    mailbox.fail_after, mailbox.error = 0, KeyError("surprise")

    with caplog.at_level(logging.WARNING, logger="dmarc_dashboard.fetcher"):
        run = await service.fetch("schedule")

    assert (run.status, run.error) == ("failed", "KeyError: 'surprise'")
    assert "fetch failed" in caplog.text
    assert any(record.exc_info for record in caplog.records)
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert config.mail_status == "error"
    assert [r.status for r in await rows(sessionmaker, FetchRun)] == ["failed"]


async def test_a_message_that_cannot_be_stored_stops_the_round_before_its_cursor(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    await configure(sessionmaker)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489")), mail(4, gzipped("ses"))]}
    real_ingest = fetcher.ingest

    async def ingest_until_the_disk_fills(sessionmaker, data_dir, file, source):
        """Store the first report, then fail as a full disk would."""
        if source.endswith(":4"):
            raise OSError(28, "No space left on device")
        return await real_ingest(sessionmaker, data_dir, file, source)

    monkeypatch.setattr(fetcher, "ingest", ingest_until_the_disk_fills)

    run = await service.fetch("schedule")

    assert run.status == "failed"
    assert run.error is not None
    assert "No space left on device" in run.error
    assert await cursors(sessionmaker) == {"INBOX": (7, 3)}
    assert set(await seen(sessionmaker)) == {3}


async def test_a_report_with_a_very_long_reporter_name_is_archived_under_a_shorter_one(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker)
    long = report_xml("rfc7489").replace(b"example.net</org_name>", b"x" * 400 + b"</org_name>")
    mailbox.folders = {
        "INBOX": [mail(3, ("long.xml.gz", gzip.compress(long))), mail(4, gzipped("ses"))]
    }

    run = await service.fetch("schedule")

    assert (run.status, run.reports_new) == ("ok", 2)
    assert await cursors(sessionmaker) == {"INBOX": (7, 4)}
    names = [Path(report.file_path).name for report in await rows(sessionmaker, Report, Report.id)]
    assert names[0].startswith("x" * 53 + "~")
    assert all(len(name.encode()) <= 200 for name in names)


async def test_a_report_that_cannot_be_archived_fails_only_its_message(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    await configure(sessionmaker)
    real_write = store_module._write_new

    def refuse_rfc7489(directory: Path, name: str, data: bytes, digest: str):
        """Refuse one report's name, as a file system does for one too long."""
        if name.startswith("example.net!"):
            raise OSError(63, "File name too long")
        return real_write(directory, name, data, digest)

    monkeypatch.setattr(store_module, "_write_new", refuse_rfc7489)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489")), mail(4, gzipped("ses"))]}

    run = await service.fetch("schedule")

    assert (run.status, run.reports_new, run.failures) == ("ok", 1, 1)
    assert await cursors(sessionmaker) == {"INBOX": (7, 4)}
    records = await seen(sessionmaker)
    assert (records[3].outcome, records[4].outcome) == ("failed", "imported")
    assert records[3].detail == "rfc7489.xml.gz: could not be archived: File name too long"


async def test_without_a_mailbox_the_round_is_recorded_as_not_configured(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    run = await service.fetch("request")

    assert (run.status, run.finished_at, run.messages, run.reports_new) == (
        "not_configured",
        NOW,
        0,
        0,
    )
    assert mailbox.configs == []
    stored = await rows(sessionmaker, FetchRun)
    assert [(r.status, r.trigger) for r in stored] == [("not_configured", "request")]


@pytest.mark.parametrize(
    "missing",
    [
        {"mail_source": None},
        {"imap_host": ""},
        {"imap_username": None},
        {"imap_password": None},
    ],
)
async def test_an_incomplete_mailbox_is_not_configured(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, missing: dict[str, Any]
) -> None:
    await configure(sessionmaker, **missing)

    run = await service.fetch("schedule")

    assert run.status == "not_configured"
    assert mailbox.configs == []


def test_a_header_that_cannot_be_decoded_is_left_out() -> None:
    class Unreadable:
        """Headers whose values raise, as a malformed header can."""

        def get(self, name: str) -> str:
            raise ValueError(f"cannot decode {name}")

    assert fetcher._header(Unreadable(), "Subject") is None
    assert fetcher._header({"Subject": "x" * 600}, "Subject") == "x" * 500
    assert fetcher._header({"Subject": ""}, "Subject") is None


#: A message whose attachment header makes the email package's modern policy raise.
POISON_HEADER = b"Content-Disposition: attachment; filename*=\"'"


def poisoned(uid: int) -> MailMessage:
    """A report message at ``uid`` whose attachment's header the modern parser trips over."""
    raw = mail(uid, gzipped("ses")).raw
    raw = raw.replace(b'Content-Disposition: attachment; filename="ses.xml.gz"', POISON_HEADER)
    assert POISON_HEADER in raw
    return MailMessage(MessageKey("INBOX", UIDVALIDITY, uid), raw)


async def test_a_message_the_email_package_trips_over_does_not_stop_its_folder(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="read")
    mailbox.folders = {"INBOX": [poisoned(3), mail(4, gzipped("rfc7489"))]}

    run = await service.fetch("schedule")

    # The legacy policy reads the attachment the modern one trips over.
    assert (run.status, run.messages, run.reports_new) == ("ok", 2, 2)
    assert await cursors(sessionmaker) == {"INBOX": (7, 4)}
    records = await seen(sessionmaker)
    assert (records[3].outcome, records[3].detail) == ("imported", None)
    assert records[4].outcome == "imported"
    again = await service.fetch("schedule")
    assert again.messages == 0


@pytest.mark.parametrize(
    "error", [IndexError("string index out of range"), RecursionError("too deep")]
)
async def test_a_message_that_cannot_be_taken_apart_is_failed_and_passed_over(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, monkeypatch, error: Exception
) -> None:
    await configure(sessionmaker, after_fetch="read")
    real = fetcher.report_files_in_message

    def extract(raw: bytes, **kwargs: Any):
        """Fail on the first message only, as a malformed one would."""
        if b"<3.7@example.net>" in raw:
            raise error
        return real(raw, **kwargs)

    monkeypatch.setattr(fetcher, "report_files_in_message", extract)
    mailbox.folders = {"INBOX": [mail(3, gzipped("ses")), mail(4, gzipped("rfc7489"))]}

    run = await service.fetch("schedule")

    assert (run.status, run.error, run.messages, run.failures) == ("ok", None, 2, 1)
    records = await seen(sessionmaker)
    assert (records[3].outcome, records[3].reports) == ("failed", 0)
    assert records[3].detail == f"unreadable message: {type(error).__name__}: {error}"
    assert records[3].subject == "Report domain: example.com"
    assert records[4].outcome == "imported"
    assert await cursors(sessionmaker) == {"INBOX": (7, 4)}
    assert [key.uid for key, _, _ in mailbox.actions] == [4]


async def test_a_report_the_parser_trips_over_fails_only_its_message(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox, monkeypatch
) -> None:
    await configure(sessionmaker)
    from dmarc_dashboard.ingest import pipeline

    real = pipeline.parse_report

    def parse(xml: bytes):
        """Fail on one report, as a parser bug triggered by strange content would."""
        if b"Example SES" in xml:
            raise RecursionError("maximum recursion depth exceeded")
        return real(xml)

    monkeypatch.setattr(pipeline, "parse_report", parse)
    mailbox.folders = {"INBOX": [mail(3, gzipped("ses")), mail(4, gzipped("rfc7489"))]}

    run = await service.fetch("schedule")

    assert (run.status, run.reports_new, run.failures) == ("ok", 1, 1)
    records = await seen(sessionmaker)
    assert records[3].outcome == "failed"
    assert records[3].detail == (
        "ses.xml.gz: could not be parsed: RecursionError: maximum recursion depth exceeded"
    )
    assert await cursors(sessionmaker) == {"INBOX": (7, 4)}


async def test_a_failing_after_fetch_action_is_tried_once_and_the_round_reads_on(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="move", after_fetch_folder="Gone")
    tried: list[int] = []

    def refuse(key: MessageKey, action: AfterFetch, target: str | None) -> None:
        """Refuse the move, as a server does for a folder that does not exist."""
        tried.append(key.uid)
        raise MailError("Moving message 3 to 'Gone': [TRYCREATE] no such folder")

    mailbox.after_fetch = refuse  # type: ignore[method-assign]
    mailbox.folders = {
        "INBOX": [
            mail(3, gzipped("rfc7489")),
            mail(4, gzipped("ses")),
            mail(5, gzipped("rfc7489", report_id="other")),
            mail(6),
        ]
    }

    run = await service.fetch("schedule")

    assert tried == [3]
    assert (run.status, run.messages, run.reports_new) == ("failed", 4, 3)
    assert run.error.splitlines() == [
        "The after-fetch action failed, so it was not applied to the rest of the round's "
        "messages: Moving message 3 to 'Gone': [TRYCREATE] no such folder",
        "It was skipped for 2 later messages with reports, each noted in its record, to be "
        "handled by hand.",
    ]
    assert await cursors(sessionmaker) == {"INBOX": (7, 6)}
    records = await seen(sessionmaker)
    assert records[3].outcome == "imported"
    assert records[3].detail == (
        "after-fetch action failed: Moving message 3 to 'Gone': [TRYCREATE] no such folder"
    )
    skipped = "after-fetch action skipped: it failed on an earlier message this round"
    assert (records[4].detail, records[5].detail) == (skipped, skipped)
    # Mail without reports is never acted on, so nothing was skipped for it.
    assert records[6].detail is None
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert (config.mail_status, config.mail_error) == ("error", run.error)


async def test_an_after_fetch_failure_is_noted_beside_other_details_and_errors(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="read")

    def refuse(key: MessageKey, action: AfterFetch, target: str | None) -> None:
        """Refuse to mark the message read."""
        raise MailError("Marking message 3 read: NO")

    mailbox.after_fetch = refuse  # type: ignore[method-assign]
    mailbox.folders = {
        "INBOX": [
            mail(3, gzipped("rfc7489"), ("report.xml.gz", b"\x1f\x8b truncated")),
            mail(4, gzipped("ses")),
        ]
    }
    mailbox.fail_after, mailbox.error = 1, MailError("connection reset by the server")

    run = await service.fetch("schedule")

    assert run.status == "failed"
    assert run.error.splitlines() == [
        "connection reset by the server",
        "The after-fetch action failed, so it was not applied to the rest of the round's "
        "messages: Marking message 3 read: NO",
    ]
    record = (await seen(sessionmaker))[3]
    assert record.detail.splitlines()[0].startswith("skipped report.xml.gz: ")
    assert record.detail.splitlines()[1] == "after-fetch action failed: Marking message 3 read: NO"
    async with session_scope(sessionmaker) as db:
        config = await read_config(db)
    assert config.mail_status == "error"


async def test_one_skipped_after_fetch_action_is_counted_in_the_singular(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, after_fetch="read")

    def refuse(key: MessageKey, action: AfterFetch, target: str | None) -> None:
        """Refuse to mark the message read."""
        raise MailError("NO")

    mailbox.after_fetch = refuse  # type: ignore[method-assign]
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489")), mail(4, gzipped("ses"))]}

    run = await service.fetch("schedule")

    assert run.error.splitlines()[1] == (
        "It was skipped for 1 later message with reports, each noted in its record, to be "
        "handled by hand."
    )


async def test_a_folder_listed_twice_is_read_once(
    service: Fetcher, sessionmaker, mailbox: FakeMailbox
) -> None:
    await configure(sessionmaker, imap_folders=["DMARC", "INBOX", "DMARC"])
    mailbox.folders = {"DMARC": [mail(3, gzipped("rfc7489"), folder="DMARC")]}

    run = await service.fetch("schedule")

    assert [folder for folder, _, _ in mailbox.reads] == ["DMARC", "INBOX"]
    assert (run.messages, run.reports_new, run.reports_duplicate) == (1, 1, 0)


def test_headers_the_modern_policy_cannot_read_fall_back_to_the_legacy_one() -> None:
    raw = (
        b"Content-Type: application/octet-stream; " + POISON_HEADER[21:] + b"\r\nSubject: s\r\n\r\n"
    )

    headers = fetcher._headers(raw)

    assert fetcher._header(headers, "Subject") == "s"


def test_headers_neither_policy_reads_are_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    class Unparsable:
        """A header parser that fails whatever the policy."""

        def __init__(self, policy: Any) -> None:
            """Accept the policy."""

        def parsebytes(self, raw: bytes) -> None:
            """Fail."""
            raise ValueError("no")

    monkeypatch.setattr(fetcher, "BytesHeaderParser", Unparsable)

    assert fetcher._headers(b"Subject: s\r\n\r\n") is None
    assert fetcher._header(None, "Subject") is None


# --- What a tick does ------------------------------------------------------------------------


async def test_a_tick_with_nothing_due_touches_the_heartbeat_and_evaluates_alerts_once(
    service: Fetcher, sessionmaker, hook: RecordingHook, tmp_path: Path, clock: Clock
) -> None:
    await service.tick()

    assert (tmp_path / "heartbeat").exists()
    assert await rows(sessionmaker, FetchRun) == []
    assert len(hook.calls) == 1

    clock.now = NOW + fetcher.ALERT_INTERVAL - timedelta(seconds=1)
    await service.tick()
    assert len(hook.calls) == 1


async def test_alerts_are_evaluated_every_interval_without_other_work(
    service: Fetcher, hook: RecordingHook, clock: Clock
) -> None:
    for minutes in (0, 9, 10, 15, 20, 31):
        clock.now = NOW + timedelta(minutes=minutes)
        await service.tick()

    # At 0 (the first tick), 10, 20 and 31 minutes: each at least ALERT_INTERVAL after the last.
    assert len(hook.calls) == 4


async def test_requests_are_taken_once_and_marked_done(
    service: Fetcher, sessionmaker, hook: RecordingHook, clock: Clock
) -> None:
    clock.now = NOW - timedelta(minutes=1)
    await service.request("fetch")
    await service.request("dns")
    await service.request("something else")
    clock.now = NOW

    await service.tick()

    requests = await rows(sessionmaker, FetchRequest, FetchRequest.id)
    assert [(r.kind, r.requested_at, r.done_at) for r in requests] == [
        ("fetch", NOW - timedelta(minutes=1), NOW),
        ("dns", NOW - timedelta(minutes=1), NOW),
        ("something else", NOW - timedelta(minutes=1), NOW),
    ]
    runs = await rows(sessionmaker, FetchRun)
    assert [(r.trigger, r.status) for r in runs] == [("request", "not_configured")]
    assert hook.calls == [(service.sessionmaker, service.sender)]

    await service.tick()

    assert len(await rows(sessionmaker, FetchRun)) == 1
    assert len(hook.calls) == 1


async def test_a_fetch_is_due_once_the_interval_has_passed(
    service: Fetcher, sessionmaker, clock: Clock, hook: RecordingHook
) -> None:
    await configure(sessionmaker, fetch_interval_minutes=30)

    await service.tick()
    runs = await rows(sessionmaker, FetchRun)
    assert [(r.trigger, r.status) for r in runs] == [("schedule", "ok")]
    assert len(hook.calls) == 1

    clock.now = NOW + timedelta(minutes=29, seconds=59)
    await service.tick()
    assert len(await rows(sessionmaker, FetchRun)) == 1
    # No fetch, but the interval since the last evaluation has passed.
    assert len(hook.calls) == 2

    clock.now = NOW + timedelta(minutes=30)
    await service.tick()
    assert len(await rows(sessionmaker, FetchRun)) == 2
    assert len(hook.calls) == 3


async def test_no_fetch_is_due_without_a_mailbox(service: Fetcher, sessionmaker) -> None:
    await service.tick()
    assert await rows(sessionmaker, FetchRun) == []


async def test_dns_is_checked_for_a_new_domain_and_then_daily(
    service: Fetcher, sessionmaker, clock: Clock, settings: Settings, hook: RecordingHook
) -> None:
    async with session_scope(sessionmaker, write=True) as db:
        config = await load_config(db)
        config.geoip_enabled = config.rdns_enabled = False
    await add(sessionmaker, Domain(name="example.com"))

    await service.tick()
    assert len(await rows(sessionmaker, DnsCheck)) == 1
    assert len(hook.calls) == 1

    clock.now = NOW + timedelta(hours=23, minutes=59)
    await service.tick()
    assert len(await rows(sessionmaker, DnsCheck)) == 1

    # Another domain arrives: it has never been checked, so a round is due for every domain.
    await add(sessionmaker, Domain(name="example.org"))
    await service.tick()
    checks = await rows(sessionmaker, DnsCheck, DnsCheck.id)
    assert len(checks) == 3

    # Every domain was checked with the new one, so the next round is a day after that.
    clock.now = NOW + timedelta(hours=47, minutes=58)
    await service.tick()
    assert len(await rows(sessionmaker, DnsCheck)) == 3

    clock.now = NOW + timedelta(hours=47, minutes=59)
    await service.tick()
    assert len(await rows(sessionmaker, DnsCheck)) == 3 + 2


async def test_dns_is_due_when_the_oldest_domain_check_is_a_day_old(
    service: Fetcher, sessionmaker
) -> None:
    await add(sessionmaker, Domain(name="example.com"), Domain(name="example.org"))
    domains = await rows(sessionmaker, Domain, Domain.name)
    await add(
        sessionmaker,
        DnsCheck(domain_id=domains[0].id, checked_at=NOW - timedelta(hours=1), result={}),
        DnsCheck(domain_id=domains[1].id, checked_at=NOW - timedelta(hours=24), result={}),
    )

    assert await service._dns_due() is True


async def test_no_dns_is_due_without_domains(service: Fetcher, sessionmaker) -> None:
    assert await service._dns_due() is False


async def test_a_requested_dns_check_runs_even_with_nothing_due(
    service: Fetcher, sessionmaker, hook: RecordingHook
) -> None:
    async with session_scope(sessionmaker, write=True) as db:
        (await load_config(db)).geoip_enabled = False
    await service.request("dns")

    await service.tick()

    assert len(hook.calls) == 1


async def test_lookups_of_new_sources_count_as_work(
    service: Fetcher, sessionmaker, settings: Settings, hook: RecordingHook
) -> None:
    await store(sessionmaker, settings.data_dir, "ses")
    domain = (await rows(sessionmaker, Domain))[0]
    await add(sessionmaker, DnsCheck(domain_id=domain.id, checked_at=NOW, result={}))

    await service.tick()

    assert [row.ip for row in await rows(sessionmaker, IpInfo)] == ["198.51.100.25"]
    assert len(hook.calls) == 1


async def test_without_an_alert_hook_a_tick_that_worked_still_finishes(
    service: Fetcher, sessionmaker
) -> None:
    service.alerts = None
    await service.request("fetch")

    await service.tick()

    assert len(await rows(sessionmaker, FetchRun)) == 1


async def test_a_request_whose_work_fails_stays_pending_for_the_next_tick(
    service: Fetcher, sessionmaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    await service.request("fetch")
    await service.request("dns")
    real = Fetcher.check_dns
    failures = [RuntimeError("database is locked")]

    async def check_dns_failing_once(self: Fetcher) -> list[DnsCheck]:
        """Fail the first time, as a locked database would."""
        if failures:
            raise failures.pop()
        return await real(self)

    monkeypatch.setattr(Fetcher, "check_dns", check_dns_failing_once)

    with pytest.raises(RuntimeError, match="database is locked"):
        await service.tick()

    requests = await rows(sessionmaker, FetchRequest, FetchRequest.id)
    assert [(r.kind, r.done_at) for r in requests] == [("fetch", NOW), ("dns", None)]

    await service.tick()

    requests = await rows(sessionmaker, FetchRequest, FetchRequest.id)
    assert [(r.kind, r.done_at) for r in requests] == [("fetch", NOW), ("dns", NOW)]
    assert len(await rows(sessionmaker, FetchRun)) == 1


async def test_a_request_that_arrives_during_its_work_is_kept_for_the_next_tick(
    service: Fetcher, sessionmaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    await service.request("fetch")
    real = Fetcher.fetch

    async def fetch_while_asked_again(self: Fetcher, trigger: str) -> FetchRun:
        """Take another request mid-round, as the interface can."""
        await self.request("fetch")
        return await real(self, trigger)

    monkeypatch.setattr(Fetcher, "fetch", fetch_while_asked_again)

    await service.tick()

    requests = await rows(sessionmaker, FetchRequest, FetchRequest.id)
    assert [r.done_at for r in requests] == [NOW, None]


async def test_an_ignored_domain_never_makes_dns_due_and_is_not_checked(
    service: Fetcher, sessionmaker
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.com", ignored=True))

    assert await service._dns_due() is False
    assert await service.check_dns() == []

    await add(sessionmaker, Domain(name="example.org"))
    assert await service._dns_due() is True
    checks = await service.check_dns()
    assert [check.result["domain"] for check in checks] == ["example.org"]
    assert await service._dns_due() is False


async def test_the_heartbeat_is_touched_between_the_steps_of_long_work(
    service: Fetcher, sessionmaker, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    beats: list[str] = []
    monkeypatch.setattr(Fetcher, "_beat", lambda _self: beats.append("beat"))
    await add(sessionmaker, Domain(name="example.com"), Domain(name="example.org"))

    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await service.check_dns()
    assert len(beats) == 2  # once per domain

    beats.clear()
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    await service.check_dns()
    assert len(beats) == 3  # the geolocation refresh, then each domain

    beats.clear()
    await store(sessionmaker, settings.data_dir, "ses")
    await store(sessionmaker, settings.data_dir, "rfc7489")
    looked_up = await service.enrich_pending()
    assert looked_up > 1
    # Before the lookups, as each address's finish, and before storing them.
    assert len(beats) == 2 + looked_up

    beats.clear()
    await service.evaluate_alerts()
    assert len(beats) == 1


# --- Looking up sources ----------------------------------------------------------------------


def write_geo(directory: Path) -> None:
    """Install the test geolocation databases in ``directory``."""
    directory.mkdir(parents=True, exist_ok=True)
    write_mmdb(directory / enrich.COUNTRY_FILE, COUNTRY_ENTRIES, "DBIP-Country-Lite")
    write_mmdb(directory / enrich.ASN_FILE, ASN_ENTRIES, "DBIP-ASN-Lite")


async def set_lookups(
    sessionmaker: async_sessionmaker[AsyncSession], *, geoip: bool, rdns: bool
) -> None:
    """Turn the geolocation and reverse-DNS lookups on or off."""
    async with session_scope(sessionmaker, write=True) as db:
        config = await load_config(db)
        config.geoip_enabled, config.rdns_enabled = geoip, rdns


async def test_no_lookups_when_both_are_turned_off(
    service: Fetcher, sessionmaker, settings: Settings
) -> None:
    await store(sessionmaker, settings.data_dir, "ses")
    await set_lookups(sessionmaker, geoip=False, rdns=False)

    assert await service.enrich_pending() == 0
    assert await rows(sessionmaker, IpInfo) == []


async def test_geolocation_only_leaves_reverse_dns_alone(
    service: Fetcher, sessionmaker, settings: Settings, clock: Clock
) -> None:
    write_geo(service.geo_dir)
    await store(sessionmaker, settings.data_dir, "rfc7489")
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    assert isinstance(service.ptr_resolver, FakePtr)
    service.ptr_resolver.names = {"192.0.2.10": ["mail.example.com."]}

    assert await service.enrich_pending() == 2

    infos = {row.ip: row for row in await rows(sessionmaker, IpInfo)}
    assert set(infos) == {"192.0.2.10", "2001:db8::1"}
    first = infos["192.0.2.10"]
    assert (first.country, first.asn, first.as_org, first.ptr) == (
        "NL",
        64496,
        "Example Networks",
        None,
    )
    assert first.looked_up_at == NOW
    assert infos["2001:db8::1"].country == "PT"
    assert service.ptr_resolver.asked == []
    # Already looked up: nothing more to do.
    assert await service.enrich_pending() == 0


async def test_reverse_dns_only_leaves_the_databases_closed(
    service: Fetcher, sessionmaker, settings: Settings
) -> None:
    write_geo(service.geo_dir)
    await store(sessionmaker, settings.data_dir, "ses")
    await set_lookups(sessionmaker, geoip=False, rdns=True)
    assert isinstance(service.ptr_resolver, FakePtr)
    service.ptr_resolver.names = {"198.51.100.25": ["Out.Example.NET."]}
    service.ptr_resolver.forward = {"out.example.net": ["198.51.100.25"]}

    assert await service.enrich_pending() == 1

    (info,) = await rows(sessionmaker, IpInfo)
    assert (info.ptr, info.ptr_confirmed, info.country, info.asn) == (
        "out.example.net",
        True,
        None,
        None,
    )
    assert service._geo is None


async def test_lookups_go_in_batches(
    service: Fetcher, sessionmaker, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetcher, "ENRICH_BATCH", 1)
    await store(sessionmaker, settings.data_dir, "rfc7489")
    await store(sessionmaker, settings.data_dir, "ses")
    await set_lookups(sessionmaker, geoip=False, rdns=True)

    assert [await service.enrich_pending() for _ in range(4)] == [1, 1, 1, 0]
    assert len(await rows(sessionmaker, IpInfo)) == 3


async def test_the_databases_are_opened_once_and_released_on_close(
    service: Fetcher, sessionmaker, settings: Settings
) -> None:
    write_geo(service.geo_dir)
    await store(sessionmaker, settings.data_dir, "rfc7489", report_id="one")
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    await service.enrich_pending()
    opened = service._geo
    assert opened is not None

    await store(sessionmaker, settings.data_dir, "ses")
    await service.enrich_pending()
    assert service._geo is opened

    await service.close()
    assert service._geo is None
    assert not opened.available
    await service.close()


async def stale(
    sessionmaker: async_sessionmaker[AsyncSession], ip: str, age: timedelta, **values: Any
) -> None:
    """Record ``ip`` as looked up ``age`` before :data:`NOW`, having found ``values``."""
    await add(sessionmaker, IpInfo(ip=ip, looked_up_at=NOW - age, **values))


async def test_an_empty_lookup_is_retried_after_a_week_and_every_one_after_three_months(
    service: Fetcher, sessionmaker, settings: Settings, clock: Clock
) -> None:
    write_geo(service.geo_dir)
    await store(sessionmaker, settings.data_dir, "rfc7489")  # 192.0.2.10 and 2001:db8::1
    await store(sessionmaker, settings.data_dir, "ses")  # 198.51.100.25
    await set_lookups(sessionmaker, geoip=True, rdns=True)
    found = {"country": "NL", "asn": 64496, "as_org": "Example Networks", "ptr": "a.example"}
    minute = timedelta(minutes=1)
    await stale(sessionmaker, "192.0.2.10", fetcher.LOOKUP_RETRY - minute, ptr="a.example")
    await stale(sessionmaker, "2001:db8::1", fetcher.LOOKUP_RETRY + minute, **found | {"ptr": None})
    await stale(sessionmaker, "198.51.100.25", fetcher.LOOKUP_REFRESH - minute, **found)

    # Only the address that has gone a week without a reverse name is due.
    assert await service.enrich_pending() == 1
    infos = {row.ip: row for row in await rows(sessionmaker, IpInfo)}
    assert infos["2001:db8::1"].looked_up_at == NOW
    assert infos["192.0.2.10"].looked_up_at == NOW - fetcher.LOOKUP_RETRY + minute

    clock.now = NOW + 2 * minute
    # Now the address without a country is a week old, and the complete one three months.
    assert await service.enrich_pending() == 2
    infos = {row.ip: row for row in await rows(sessionmaker, IpInfo)}
    assert (infos["192.0.2.10"].country, infos["192.0.2.10"].looked_up_at) == ("NL", clock.now)
    assert infos["198.51.100.25"].looked_up_at == clock.now
    assert await service.enrich_pending() == 0


async def test_new_addresses_are_looked_up_before_stale_ones(
    service: Fetcher, sessionmaker, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetcher, "ENRICH_BATCH", 1)
    await store(sessionmaker, settings.data_dir, "rfc7489")
    await set_lookups(sessionmaker, geoip=False, rdns=True)
    await stale(sessionmaker, "192.0.2.10", fetcher.LOOKUP_REFRESH + timedelta(minutes=1))

    assert await service.enrich_pending() == 1

    infos = {row.ip: row.looked_up_at for row in await rows(sessionmaker, IpInfo)}
    assert infos == {
        "192.0.2.10": NOW - fetcher.LOOKUP_REFRESH - timedelta(minutes=1),
        "2001:db8::1": NOW,
    }


async def test_a_missing_country_is_not_retried_without_the_databases(
    service: Fetcher, sessionmaker, settings: Settings
) -> None:
    await store(sessionmaker, settings.data_dir, "rfc7489")
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    for ip in ("192.0.2.10", "2001:db8::1"):
        await stale(sessionmaker, ip, timedelta(days=30))

    assert await service.enrich_pending() == 0

    await service.close()
    write_geo(service.geo_dir)
    assert await service.enrich_pending() == 2
    infos = {row.ip: row.country for row in await rows(sessionmaker, IpInfo)}
    assert infos == {"192.0.2.10": "NL", "2001:db8::1": "PT"}


async def test_a_lookup_turned_off_keeps_what_was_found_before(
    service: Fetcher, sessionmaker, settings: Settings, clock: Clock
) -> None:
    await store(sessionmaker, settings.data_dir, "rfc7489", report_id="one")
    old = {"country": "DE", "asn": 1, "as_org": "Old", "ptr": "old.example", "ptr_confirmed": True}
    await stale(sessionmaker, "192.0.2.10", fetcher.LOOKUP_REFRESH + timedelta(minutes=1), **old)
    await stale(sessionmaker, "2001:db8::1", timedelta(0), **old)
    await set_lookups(sessionmaker, geoip=False, rdns=True)
    assert isinstance(service.ptr_resolver, FakePtr)
    service.ptr_resolver.names = {"192.0.2.10": ["new.example."]}

    assert await service.enrich_pending() == 1

    info = (await rows(sessionmaker, IpInfo, IpInfo.ip))[0]
    assert (info.ip, info.country, info.asn, info.as_org) == ("192.0.2.10", "DE", 1, "Old")
    assert (info.ptr, info.ptr_confirmed, info.looked_up_at) == ("new.example", False, NOW)

    await set_lookups(sessionmaker, geoip=True, rdns=False)
    write_geo(service.geo_dir)
    clock.now = NOW + fetcher.LOOKUP_REFRESH + timedelta(minutes=1)
    assert await service.enrich_pending() == 2

    info = (await rows(sessionmaker, IpInfo, IpInfo.ip))[0]
    assert (info.country, info.asn, info.as_org) == ("NL", 64496, "Example Networks")
    assert (info.ptr, info.ptr_confirmed) == ("new.example", False)


# --- DNS checks ------------------------------------------------------------------------------


def release(tmp_path: Path, entries: dict[str, Any], name: str) -> bytes:
    """A gzipped geolocation database, as DB-IP publishes it."""
    return gzip.compress(write_mmdb(tmp_path / f"{name}.mmdb", entries).read_bytes())


async def test_each_domain_is_checked_and_compared_with_its_last_check(
    service: Fetcher, sessionmaker, clock: Clock
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.org"), Domain(name="example.com"))
    assert isinstance(service.dns_resolver, FakeDns)
    dns = service.dns_resolver
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=reject"]}

    first = await service.check_dns()

    assert [check.result["domain"] for check in first] == ["example.com", "example.org"]
    assert [check.changes for check in first] == [[], []]
    assert first[0].result["dmarc_record"] == "v=DMARC1; p=reject"
    assert first[0].checked_at == NOW

    clock.now = NOW + timedelta(days=1)
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=none"]}
    second = await service.check_dns()

    assert [change["code"] for change in second[0].changes] == ["dmarc_policy_weakened"]
    assert second[1].changes == []
    stored = await rows(sessionmaker, DnsCheck, DnsCheck.id)
    assert len(stored) == 4
    assert stored[2].result == second[0].result
    assert stored[2].changes == second[0].changes


async def test_the_comparison_is_with_the_newest_check_even_within_one_second(
    service: Fetcher, sessionmaker
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.com"))
    assert isinstance(service.dns_resolver, FakeDns)
    dns = service.dns_resolver
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=reject"]}
    await service.check_dns()
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=quarantine"]}
    await service.check_dns()

    # Same clock reading for all three: the latest row by id is the one compared with.
    (third,) = await service.check_dns()

    assert third.changes == []


async def test_only_recent_dkim_selectors_of_the_domain_are_looked_up(
    service: Fetcher, sessionmaker, settings: Settings, clock: Clock
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await store(sessionmaker, settings.data_dir, "rfc7489")
    record = (await rows(sessionmaker, Record))[0]
    # An SPF result never names a selector worth checking, nor does an empty one.
    await add(
        sessionmaker,
        AuthResult(
            record_id=record.id, kind="spf", domain="example.com", result="pass", selector="spfsel"
        ),
        AuthResult(
            record_id=record.id, kind="dkim", domain="example.com", result="pass", selector=""
        ),
    )
    assert isinstance(service.dns_resolver, FakeDns)
    dns = service.dns_resolver

    await service.check_dns()

    dkim = [name for name in dns.asked if "_domainkey" in name]
    assert dkim == ["sel1._domainkey.example.com"]

    # The report began on 14 Nov 2023; thirty days on, its selectors are no longer recent.
    dns.asked.clear()
    clock.now = datetime(2023, 12, 14, 0, 0, 1, tzinfo=UTC)
    await service.check_dns()
    assert [name for name in dns.asked if "_domainkey" in name] == []


async def test_a_failing_lookup_is_kept_as_a_finding(service: Fetcher, sessionmaker) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.com"))
    assert isinstance(service.dns_resolver, FakeDns)
    service.dns_resolver.failing = {"_dmarc.example.com"}

    (check,) = await service.check_dns()

    assert "dmarc" in check.result["failed_checks"]


async def test_a_failed_part_keeps_its_last_good_records_and_findings(
    service: Fetcher, sessionmaker, clock: Clock
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.com"))
    assert isinstance(service.dns_resolver, FakeDns)
    dns = service.dns_resolver
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=none; rua=mailto:d@example.com"]}
    (first,) = await service.check_dns()
    dmarc_findings = [f for f in first.result["findings"] if f["check"] == "dmarc"]
    assert "dmarc_policy_none" in [f["code"] for f in dmarc_findings]

    clock.now = NOW + timedelta(days=1)
    dns.failing = {"_dmarc.example.com"}
    (second,) = await service.check_dns()

    assert second.result["failed_checks"] == ["dmarc"]
    assert second.result["dmarc_record"] == "v=DMARC1; p=none; rua=mailto:d@example.com"
    assert second.result["carried"] == {"dmarc": NOW.isoformat()}
    carried = [f for f in second.result["findings"] if f["code"] != "dns_lookup_failed"]
    assert [f for f in carried if f["check"] == "dmarc"] == dmarc_findings
    assert [f["code"] for f in second.result["findings"]].count("dns_lookup_failed") == 1
    assert second.changes == []

    # A second outage carries the same records, still dated from the check that read them.
    clock.now = NOW + timedelta(days=2)
    (third,) = await service.check_dns()
    assert third.result["carried"] == {"dmarc": NOW.isoformat()}
    assert third.result["findings"] == second.result["findings"]


async def test_a_change_made_during_an_outage_is_reported_once_it_ends(
    service: Fetcher, sessionmaker, clock: Clock
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.com"))
    assert isinstance(service.dns_resolver, FakeDns)
    dns = service.dns_resolver
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=reject"]}
    await service.check_dns()
    clock.now = NOW + timedelta(days=1)
    dns.failing = {"_dmarc.example.com"}
    await service.check_dns()

    clock.now = NOW + timedelta(days=2)
    dns.failing = set()
    dns.txt_records = {"_dmarc.example.com": ["v=DMARC1; p=none"]}
    (after,) = await service.check_dns()

    assert [change["code"] for change in after.changes] == ["dmarc_policy_weakened"]
    assert after.result["carried"] == {}


async def test_a_dns_round_refreshes_the_geolocation_databases(
    service: Fetcher, sessionmaker, settings: Settings, tmp_path: Path
) -> None:
    write_geo(service.geo_dir)
    await store(sessionmaker, settings.data_dir, "ses")
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    await service.enrich_pending()
    assert service._geo is not None
    newer = {"198.51.100.0/24": {"country": {"iso_code": "DE"}}}
    download = FakeDownload(
        {
            "https://download.db-ip.com/free/dbip-country-lite-2023-11.mmdb.gz": release(
                tmp_path, newer, "country"
            )
        }
    )
    service.http_get = download

    await service.check_dns()

    assert download.asked == [
        "https://download.db-ip.com/free/dbip-country-lite-2023-11.mmdb.gz",
        "https://download.db-ip.com/free/dbip-asn-lite-2023-11.mmdb.gz",
        "https://download.db-ip.com/free/dbip-asn-lite-2023-10.mmdb.gz",
    ]
    assert service._geo is None
    assert service._open_geo().lookup("198.51.100.25").country == "DE"


async def test_a_refresh_that_changes_nothing_keeps_the_databases_open(
    service: Fetcher, sessionmaker, settings: Settings
) -> None:
    write_geo(service.geo_dir)
    await store(sessionmaker, settings.data_dir, "ses")
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    await service.enrich_pending()
    opened = service._geo

    await service.check_dns()

    assert service._geo is opened


async def test_a_refresh_with_nothing_open_installs_without_reopening(
    service: Fetcher, sessionmaker, tmp_path: Path
) -> None:
    service.http_get = FakeDownload(
        {
            "https://download.db-ip.com/free/dbip-asn-lite-2023-11.mmdb.gz": release(
                tmp_path, ASN_ENTRIES, "asn"
            )
        }
    )

    await service.refresh_geo()

    assert (service.geo_dir / enrich.ASN_FILE).exists()
    assert service._geo is None


async def test_dns_checks_go_on_when_the_geolocation_refresh_fails(
    service: Fetcher, sessionmaker, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    await add(sessionmaker, Domain(name="example.com"))

    async def broken(*args: Any, **kwargs: Any) -> list[enrich.GeoRefresh]:
        """Fail as a full disk would."""
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(enrich, "refresh_geo_databases", broken)

    with caplog.at_level(logging.ERROR, logger="dmarc_dashboard.fetcher"):
        checks = await service.check_dns()

    assert len(checks) == 1
    assert "refreshing the geolocation databases failed" in caplog.text


async def test_no_refresh_when_geolocation_is_turned_off(service: Fetcher, sessionmaker) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=True)
    assert isinstance(service.http_get, FakeDownload)

    await service.check_dns()

    assert service.http_get.asked == []
    assert not service.geo_dir.exists()


# --- The commands and the loop ---------------------------------------------------------------


@dataclass
class Wiring:
    """What the module-level entry points built, for the tests to inspect."""

    fetchers: list[Fetcher] = field(default_factory=list)
    disposed: list[AsyncEngine] = field(default_factory=list)
    closed: list[Fetcher] = field(default_factory=list)


@pytest.fixture
def wiring(
    monkeypatch: pytest.MonkeyPatch,
    engine: AsyncEngine,
    mailbox: FakeMailbox,
    hook: RecordingHook,
    clock: Clock,
    tmp_path: Path,
) -> Wiring:
    """Make the entry points build fetchers on the stand-ins, and record their clean-up.

    The schema check passes (the database was built from the models), and the alert hook is the
    recording one.
    """
    found = Wiring()
    real_dispose = AsyncEngine.dispose
    real_close = Fetcher.close

    async def schema_is_current(url: str, location: Any) -> bool:
        """The models' schema counts as current."""
        return True

    async def dispose(self: AsyncEngine, close: bool = True) -> None:
        """Dispose of the engine, and remember that it was."""
        found.disposed.append(self)
        await real_dispose(self, close)

    async def close(self: Fetcher) -> None:
        """Close the fetcher, and remember that it was."""
        found.closed.append(self)
        await real_close(self)

    def build(settings: Settings, sessionmaker) -> Fetcher:
        """A fetcher on the stand-ins, with the alert hook the service would choose."""
        built = Fetcher(
            settings,
            sessionmaker,
            mailbox=mailbox,
            dns_resolver=FakeDns(),
            ptr_resolver=FakePtr(),
            sender=RecordingSender(),
            alerts=fetcher.default_alert_hook(),
            http_get=FakeDownload(),
            clock=clock,
            heartbeat=tmp_path / "heartbeat",
        )
        found.fetchers.append(built)
        return built

    monkeypatch.setattr("dmarc_dashboard.cli.schema_is_current", schema_is_current)
    monkeypatch.setattr(AsyncEngine, "dispose", dispose)
    monkeypatch.setattr(Fetcher, "close", close)
    monkeypatch.setattr(fetcher, "build_fetcher", build)
    monkeypatch.setattr(fetcher, "default_alert_hook", lambda: hook)
    return found


async def test_run_once_fetches_looks_up_and_raises_alerts(
    wiring: Wiring,
    settings: Settings,
    sessionmaker,
    mailbox: FakeMailbox,
    hook: RecordingHook,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await configure(sessionmaker)
    await set_lookups(sessionmaker, geoip=False, rdns=True)
    mailbox.folders = {"INBOX": [mail(3, gzipped("rfc7489")), mail(4, gzipped("rfc7489"))]}

    status = await fetcher.run_once(settings, trigger="cli")

    assert status == 0
    assert capsys.readouterr().out == (
        "fetch ok: 2 messages, 1 new reports, 1 already kept, 0 not reports\n"
    )
    assert [r.trigger for r in await rows(sessionmaker, FetchRun)] == ["cli"]
    assert len(await rows(sessionmaker, IpInfo)) == 2
    (built,) = wiring.fetchers
    assert hook.calls == [(built.sessionmaker, built.sender)]
    assert wiring.closed == [built]
    assert len(wiring.disposed) == 1


async def test_run_once_exits_1_and_says_why_when_the_round_failed(
    wiring: Wiring,
    settings: Settings,
    sessionmaker,
    mailbox: FakeMailbox,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await configure(sessionmaker)
    mailbox.open_error = MailError("imap.example.com: connection refused")

    status = await fetcher.run_once(settings)

    assert status == 1
    assert capsys.readouterr().out == (
        "fetch failed: 0 messages, 0 new reports, 0 already kept, 0 not reports\n"
        "  imap.example.com: connection refused\n"
    )
    assert len(wiring.closed) == 1
    assert len(wiring.disposed) == 1


async def test_run_once_without_a_mailbox_or_alerts_exits_0(
    wiring: Wiring,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(fetcher, "default_alert_hook", lambda: None)

    assert await fetcher.run_once(settings) == 0
    assert capsys.readouterr().out.startswith("fetch not_configured: 0 messages")


async def test_the_engine_is_disposed_when_the_work_raises(
    wiring: Wiring, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(self: Any, trigger: str) -> FetchRun:
        """Fail outside the round's own error handling."""
        raise RuntimeError("database gone")

    monkeypatch.setattr(Fetcher, "fetch", broken)

    with pytest.raises(RuntimeError, match="database gone"):
        await fetcher.run_once(settings)
    assert len(wiring.closed) == 1
    assert len(wiring.disposed) == 1


async def test_check_dns_once_prints_each_domains_findings(
    wiring: Wiring,
    settings: Settings,
    sessionmaker,
    hook: RecordingHook,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await set_lookups(sessionmaker, geoip=False, rdns=False)
    await add(sessionmaker, Domain(name="example.com"))

    status = await fetcher.check_dns_once(settings)

    assert status == 0
    out = capsys.readouterr().out.splitlines()
    (check,) = await rows(sessionmaker, DnsCheck)
    findings = check.result["findings"]
    assert findings
    assert out[0] == f"example.com: {len(findings)} findings"
    assert out[1:] == [f"  [{f['severity']}] {f['message']}" for f in findings]
    assert len(hook.calls) == 1
    assert len(wiring.closed) == 1
    assert len(wiring.disposed) == 1


async def test_check_dns_once_without_alerts_or_domains(
    wiring: Wiring,
    settings: Settings,
    sessionmaker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(fetcher, "default_alert_hook", lambda: None)
    await set_lookups(sessionmaker, geoip=False, rdns=False)

    assert await fetcher.check_dns_once(settings) == 0
    assert capsys.readouterr().out == ""


async def test_run_forever_waits_for_the_schema_then_ticks_until_cancelled(
    wiring: Wiring,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    waited: list[tuple[str, Path, float]] = []
    ticks: list[int] = []
    delays: list[float] = []
    real_sleep = asyncio.sleep

    async def wait(url: str, location: Path, *, timeout: float) -> None:
        """Record what the service waited for."""
        waited.append((url, location, timeout))

    async def tick(self: Fetcher) -> None:
        """Fail once, then work, then stop as a cancellation would."""
        ticks.append(len(ticks))
        if len(ticks) == 1:
            raise RuntimeError("database is locked")
        if len(ticks) == 3:
            raise asyncio.CancelledError

    async def pause(stop: asyncio.Event, delay: float) -> None:
        """Record the pause between ticks without waiting it out."""
        delays.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(fetcher, "wait_for_current_schema", wait)
    monkeypatch.setattr(Fetcher, "tick", tick)
    monkeypatch.setattr(fetcher, "_pause", pause)

    with (
        caplog.at_level(logging.INFO, logger="dmarc_dashboard.fetcher"),
        pytest.raises(asyncio.CancelledError),
    ):
        await fetcher.run_forever(settings)

    assert waited == [(settings.resolved_database_url, ALEMBIC, fetcher.SCHEMA_WAIT_SECONDS)]
    assert len(ticks) == 3
    assert len(delays) == 2
    assert all(fetcher.TICK_SECONDS - 1 < delay <= fetcher.TICK_SECONDS for delay in delays)
    assert "fetcher tick failed" in caplog.text
    assert len(wiring.closed) == 1
    assert len(wiring.disposed) == 1


async def test_a_tick_longer_than_the_interval_is_followed_at_once(
    wiring: Wiring, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    delays: list[float] = []
    real_sleep = asyncio.sleep
    clock = iter([100.0, 100.0 + fetcher.TICK_SECONDS + 3])

    async def wait(url: str, location: Path, *, timeout: float) -> None:
        """The schema is current."""

    async def tick(self: Fetcher) -> None:
        """Take no time of its own."""

    async def pause(stop: asyncio.Event, delay: float) -> None:
        """Record the pause, then stop the loop."""
        delays.append(delay)
        await real_sleep(0)
        raise asyncio.CancelledError

    monkeypatch.setattr(fetcher, "wait_for_current_schema", wait)
    monkeypatch.setattr(Fetcher, "tick", tick)
    monkeypatch.setattr(fetcher, "_pause", pause)
    # The module's own view of the clock only: the event loop keeps the real one.
    monkeypatch.setattr(fetcher, "time", SimpleNamespace(monotonic=lambda: next(clock)))

    with pytest.raises(asyncio.CancelledError):
        await fetcher.run_forever(settings)

    assert delays == [0.0]


async def test_run_once_refreshes_the_geolocation_databases_before_looking_up(
    wiring: Wiring, settings: Settings, sessionmaker, tmp_path: Path, monkeypatch
) -> None:
    await store(sessionmaker, settings.data_dir, "rfc7489")
    await set_lookups(sessionmaker, geoip=True, rdns=False)
    order: list[str] = []
    real_refresh = Fetcher.refresh_geo

    async def refresh(self: Fetcher) -> None:
        """Install the databases, as this month's download would."""
        order.append("refresh")
        write_geo(self.geo_dir)
        await real_refresh(self)

    monkeypatch.setattr(Fetcher, "refresh_geo", refresh)

    assert await fetcher.run_once(settings) == 0

    assert order == ["refresh"]
    infos = {row.ip: row.country for row in await rows(sessionmaker, IpInfo)}
    assert infos == {"192.0.2.10": "NL", "2001:db8::1": "PT"}


async def test_rounds_left_running_are_marked_failed_when_the_service_starts(
    wiring: Wiring,
    settings: Settings,
    sessionmaker,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await add(
        sessionmaker,
        FetchRun(trigger="schedule", started_at=NOW - timedelta(hours=1)),
        FetchRun(trigger="request", started_at=NOW - timedelta(hours=2), status="ok"),
    )

    async def wait(url: str, location: Path, *, timeout: float) -> None:
        """The schema is current."""

    async def tick(self: Fetcher) -> None:
        """Stop at once."""
        raise asyncio.CancelledError

    monkeypatch.setattr(fetcher, "wait_for_current_schema", wait)
    monkeypatch.setattr(Fetcher, "tick", tick)

    with (
        caplog.at_level(logging.WARNING, logger="dmarc_dashboard.fetcher"),
        pytest.raises(asyncio.CancelledError),
    ):
        await fetcher.run_forever(settings)

    runs = await rows(sessionmaker, FetchRun, FetchRun.started_at)
    assert [(r.status, r.error, r.finished_at) for r in runs] == [
        ("ok", None, None),
        ("failed", fetcher.INTERRUPTED, NOW),
    ]
    assert "marked 1 interrupted fetch rounds failed" in caplog.text


async def test_the_service_refuses_to_start_without_its_migrations(
    wiring: Wiring, settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dmarc_dashboard.cli import SchemaNotCurrent

    waited: list[str] = []

    async def wait(url: str, location: Path, *, timeout: float) -> None:
        """Record the wait, which should not happen."""
        waited.append(url)

    monkeypatch.setattr(fetcher, "wait_for_current_schema", wait)
    missing = settings.model_copy(update={"alembic_dir": tmp_path / "nowhere"})

    with pytest.raises(SchemaNotCurrent, match="set ALEMBIC_DIR"):
        await fetcher.run_forever(missing)
    assert waited == []


def test_the_default_alert_hook_is_the_alerts_evaluation(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    import types

    alerts = types.ModuleType("dmarc_dashboard.alerts")

    async def evaluate(sessionmaker: Any, sender: Any) -> None:
        """The stand-in evaluation."""

    alerts.evaluate = evaluate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "dmarc_dashboard.alerts", alerts)

    assert fetcher.default_alert_hook() is evaluate


def test_the_heartbeat_is_fresh_only_when_recent(tmp_path: Path) -> None:
    path = tmp_path / "heartbeat"
    assert heartbeat_is_fresh(path=path) is False

    path.touch()
    assert heartbeat_is_fresh(path=path) is True

    old = time.time() - 121
    os.utime(path, (old, old))
    assert heartbeat_is_fresh(path=path) is False
    assert heartbeat_is_fresh(max_age_seconds=180, path=path) is True


def test_the_default_fetcher_reads_a_real_mailbox() -> None:
    fields = {f.name: f.default for f in Fetcher.__dataclass_fields__.values()}
    assert fields["heartbeat"] == fetcher.HEARTBEAT
    assert fields["mailbox"] is fetcher.ImapSource


async def test_saved_settings_that_cannot_connect_fail_the_round(
    service: Fetcher, sessionmaker
) -> None:
    await configure(sessionmaker, imap_port=0)

    run = await service.fetch("schedule")

    assert run.status == "failed"
    assert run.error.startswith("The saved mailbox settings are invalid: ")
    async with session_scope(sessionmaker) as db:
        config = await load_config(db)
    assert (config.mail_status, config.mail_error) == ("error", run.error)


async def test_a_failed_download_is_not_tried_again_for_an_hour(
    service: Fetcher, clock: Clock
) -> None:
    asked: list[str] = []

    async def unreachable(url: str) -> bytes | None:
        """Fail as a site that is down would."""
        asked.append(url)
        raise OSError("connection refused")

    service.http_get = unreachable

    await service.refresh_geo()
    tried = len(asked)
    await service.refresh_geo()
    clock.now += timedelta(minutes=59)
    await service.refresh_geo()
    assert tried > 0 and len(asked) == tried

    clock.now += timedelta(minutes=2)
    service.http_get = FakeDownload()
    await service.refresh_geo()
    assert service._geo_failed_at is None


def test_dns_servers_are_the_systems_unless_named() -> None:
    assert fetcher.resolver_for(None).nameservers == fetcher.resolver_for("").nameservers
    named = fetcher.resolver_for(" 192.0.2.53, 2001:db8::53  198.51.100.53 ")
    assert named.nameservers == ["192.0.2.53", "2001:db8::53", "198.51.100.53"]
    with pytest.raises(ValueError):
        fetcher.resolver_for("dns.example.com")


def test_the_service_asks_the_named_dns_servers(settings, sessionmaker) -> None:
    settings.dns_servers = "192.0.2.53"
    service = fetcher.build_fetcher(settings, sessionmaker)
    assert service.dns_resolver._resolver.nameservers == ["192.0.2.53"]
    assert service.ptr_resolver._resolver.nameservers == ["192.0.2.53"]
    assert service.alerts is not None


async def test_a_stop_request_ends_the_service_after_its_round(
    wiring: Wiring, settings: Settings, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    stop = asyncio.Event()
    ticks: list[int] = []

    async def wait(url: str, location: Path, *, timeout: float) -> None:
        """The schema is current."""

    async def tick(self: Fetcher) -> None:
        """Ask the service to stop during its second round."""
        ticks.append(len(ticks))
        if len(ticks) == 2:
            stop.set()

    async def pause(event: asyncio.Event, delay: float) -> None:
        """No pause between rounds."""

    monkeypatch.setattr(fetcher, "wait_for_current_schema", wait)
    monkeypatch.setattr(Fetcher, "tick", tick)
    monkeypatch.setattr(fetcher, "_pause", pause)

    with caplog.at_level(logging.INFO, logger="dmarc_dashboard.fetcher"):
        assert await fetcher.run_forever(settings, stop) == 0

    assert ticks == [0, 1]
    assert "fetcher stopped" in caplog.text
    assert (len(wiring.closed), len(wiring.disposed)) == (1, 1)


async def test_sigterm_stops_the_service_and_its_handler_goes_with_it(
    wiring: Wiring, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def wait(url: str, location: Path, *, timeout: float) -> None:
        """The schema is current."""

    async def tick(self: Fetcher) -> None:
        """Receive SIGTERM as docker stop sends it."""
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.sleep(0)

    monkeypatch.setattr(fetcher, "wait_for_current_schema", wait)
    monkeypatch.setattr(Fetcher, "tick", tick)

    assert await asyncio.wait_for(fetcher.run_forever(settings), 5) == 0
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL


async def test_a_pause_ends_early_when_asked_to_stop() -> None:
    stop = asyncio.Event()
    started = time.monotonic()
    await fetcher._pause(stop, 0.01)
    assert time.monotonic() - started >= 0.01

    stop.set()
    started = time.monotonic()
    await fetcher._pause(stop, 30)
    assert time.monotonic() - started < 1
