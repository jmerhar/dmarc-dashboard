"""The IMAP source against a real server, GreenMail in a container (see conftest.py).

Run with ``make test-integration``; the default test run leaves these out. The fixtures are
conftest.py's: ``greenmail`` is its ``GreenMail`` and ``mailbox`` its ``Mailbox``.
"""

from __future__ import annotations

import time
from datetime import UTC, date, datetime

import pytest

from dmarc_dashboard.mail.base import (
    AfterFetch,
    Cursor,
    FolderCount,
    MailAuthError,
    MailError,
    MailMessage,
)
from dmarc_dashboard.mail.imap import ImapConfig, ImapSession, ImapSource

pytestmark = pytest.mark.integration


def make_source(greenmail, **overrides: object) -> ImapSource:
    """A source logging in to GreenMail over implicit TLS, trusting its certificate."""
    values: dict = {
        "host": "127.0.0.1",
        "port": greenmail.imaps_port,
        "username": greenmail.user,
        "password": greenmail.password,
        "timeout": 10,
    }
    values.update(overrides)
    return ImapSource(ImapConfig(**values), ssl_context=greenmail.context)


def subjects(messages: list[MailMessage]) -> list[bytes]:
    """Each message's Subject header value."""
    found = []
    for message in messages:
        header = next(line for line in message.raw.splitlines() if line.startswith(b"Subject: "))
        found.append(header.removeprefix(b"Subject: "))
    return found


def read(session: ImapSession, folder: str, cursor: Cursor | None = None, since=None) -> list:
    """Every new message in ``folder``."""
    return list(session.new_messages(folder, cursor, since))


def test_reads_the_inbox_without_marking_anything_read(greenmail, mailbox) -> None:
    """Mail delivered over SMTP is read oldest first, and LEAVE leaves \\Seen unset."""
    sent = [mailbox.deliver("first"), mailbox.deliver("second")]
    with make_source(greenmail).open() as session:
        messages = read(session, "INBOX")
        for message in messages:
            session.after_fetch(message.key, AfterFetch.LEAVE, None)
    assert subjects(messages) == sent
    assert [m.key.uid for m in messages] == sorted(m.key.uid for m in messages)
    assert {m.key.uidvalidity for m in messages} == {mailbox.uidvalidity("INBOX")}
    assert all("\\Seen" not in flags for flags in mailbox.flags("INBOX").values())


def test_reads_folders_with_spaces_and_non_ascii_names(greenmail, mailbox) -> None:
    """Names are encoded the way the server lists them: RFC 3501's modified UTF-7."""
    mailbox.create("Poro&AQ0-ila DMARC", encoded=True)
    mailbox.create("[Gmail]/All Mail")
    mailbox.append("Poročila DMARC", "non-ascii")
    mailbox.append("[Gmail]/All Mail", "gmail-style")
    with make_source(greenmail).open() as session:
        assert subjects(read(session, "Poročila DMARC")) == [b"non-ascii"]
        assert subjects(read(session, "[Gmail]/All Mail")) == [b"gmail-style"]


def test_a_cursor_returns_only_newer_messages(greenmail, mailbox) -> None:
    """A second read past the first one's last UID returns only what arrived since."""
    mailbox.deliver("old")
    with make_source(greenmail).open() as session:
        (first,) = read(session, "INBOX")
    cursor = Cursor(first.key.uidvalidity, first.key.uid)
    mailbox.deliver("new")
    with make_source(greenmail).open() as session:
        assert subjects(read(session, "INBOX", cursor)) == [b"new"]
        newest = read(session, "INBOX", cursor)[-1].key
        assert read(session, "INBOX", Cursor(newest.uidvalidity, newest.uid)) == []


def test_since_limits_a_first_read(greenmail, mailbox) -> None:
    """Messages received before ``since`` are left out of a read from the start."""
    mailbox.create("Reports")
    mailbox.append("Reports", "last-year", datetime(2025, 6, 1, 12, tzinfo=UTC))
    mailbox.append("Reports", "this-year", datetime(2026, 6, 1, 12, tzinfo=UTC))
    with make_source(greenmail).open() as session:
        assert subjects(read(session, "Reports", since=date(2026, 1, 1))) == [b"this-year"]
        assert len(read(session, "Reports")) == 2


def test_extra_search_criteria_filter_the_read(greenmail, mailbox) -> None:
    """The configured criteria go to the server with the rest of the search."""
    mailbox.deliver("Report domain: example.com")
    mailbox.deliver("Lunch?")
    with make_source(greenmail, search='SUBJECT "Report domain"').open() as session:
        assert subjects(read(session, "INBOX")) == [b"Report domain: example.com"]


def test_mark_read_sets_seen(greenmail, mailbox) -> None:
    """MARK_READ flags the message \\Seen and nothing else."""
    mailbox.deliver("one")
    mailbox.deliver("two")
    with make_source(greenmail).open() as session:
        first, _ = read(session, "INBOX")
        session.after_fetch(first.key, AfterFetch.MARK_READ, None)
    flags = mailbox.flags("INBOX")
    assert flags[first.key.uid] == {"\\Seen"}
    assert all("\\Seen" not in f for uid, f in flags.items() if uid != first.key.uid)


def test_move_moves_the_message(greenmail, mailbox) -> None:
    """MOVE takes the message out of its folder into the target."""
    mailbox.create("Archivé")
    mailbox.deliver("keep")
    mailbox.deliver("move")
    with make_source(greenmail).open() as session:
        keep, move = read(session, "INBOX")
        session.after_fetch(move.key, AfterFetch.MOVE, "Archivé")
        assert subjects(read(session, "Archivé")) == [b"move"]
    assert list(mailbox.flags("INBOX")) == [keep.key.uid]


def test_move_without_the_move_extension(greenmail, mailbox) -> None:
    """COPY, \\Deleted and UID EXPUNGE do the same, and spare other deleted messages."""
    mailbox.create("Archive")
    mailbox.deliver("other")
    mailbox.deliver("move")
    with make_source(greenmail).open() as session:
        # GreenMail has MOVE; the source is made to behave as on a server without it.
        session._capabilities.discard("MOVE")
        other, move = read(session, "INBOX")
        mailbox.conn.select("INBOX")
        mailbox.conn.uid("STORE", str(other.key.uid), "+FLAGS", r"(\Deleted)")
        # Leaving by EXAMINE rather than CLOSE, which would expunge the message.
        mailbox.conn.select("INBOX", readonly=True)
        session.after_fetch(move.key, AfterFetch.MOVE, "Archive")
        assert subjects(read(session, "Archive")) == [b"move"]
    assert mailbox.flags("INBOX") == {other.key.uid: {"\\Deleted"}}


def test_moving_to_a_missing_folder_fails(greenmail, mailbox) -> None:
    """A target that does not exist is a MailError, and the message stays put."""
    mailbox.deliver("stay")
    with make_source(greenmail).open() as session:
        (message,) = read(session, "INBOX")
        with pytest.raises(MailError, match="Moving message"):
            session.after_fetch(message.key, AfterFetch.MOVE, "No such folder")
    assert list(mailbox.flags("INBOX")) == [message.key.uid]


def test_a_uidvalidity_reset_reads_from_the_start(greenmail, mailbox) -> None:
    """A folder deleted and made again gets a new UIDVALIDITY, so the old cursor is ignored."""
    mailbox.create("Reports")
    mailbox.append("Reports", "a")
    mailbox.append("Reports", "b")
    with make_source(greenmail).open() as session:
        last = read(session, "Reports")[-1].key
    mailbox.delete("Reports")
    # GreenMail's UIDVALIDITY counts seconds, so the new folder must be made in a later one.
    time.sleep(1.1)
    mailbox.create("Reports")
    mailbox.append("Reports", "fresh")
    assert mailbox.uidvalidity("Reports") != last.uidvalidity
    with make_source(greenmail).open() as session:
        messages = read(session, "Reports", Cursor(last.uidvalidity, last.uid))
        assert subjects(messages) == [b"fresh"]
        session.after_fetch(last, AfterFetch.MARK_READ, None)
    assert mailbox.flags("Reports") == {messages[0].key.uid: set()}


def test_count_reports_each_folder(greenmail, mailbox) -> None:
    """The connection test counts what exists and reports what does not."""
    mailbox.create("Reports")
    mailbox.append("Reports", "old", datetime(2025, 1, 1, tzinfo=UTC))
    mailbox.append("Reports", "new", datetime(2026, 2, 1, tzinfo=UTC))
    with make_source(greenmail).open() as session:
        counts = session.count(["Reports", "Missing", "INBOX"], date(2026, 1, 1))
    assert counts == [
        FolderCount("Reports", exists=True, candidates=1),
        FolderCount("Missing", exists=False, candidates=0),
        FolderCount("INBOX", exists=True, candidates=0),
    ]


def test_starttls_on_the_plain_port(greenmail, mailbox) -> None:
    """STARTTLS upgrades the connection before logging in."""
    mailbox.deliver("over starttls")
    source = make_source(greenmail, port=greenmail.imap_port, security="starttls")
    with source.open() as session:
        assert subjects(read(session, "INBOX")) == [b"over starttls"]


def test_a_wrong_password_is_an_auth_error(greenmail) -> None:
    """The server's refusal is a MailAuthError that does not repeat the password."""
    with pytest.raises(MailAuthError) as caught, make_source(greenmail, password="hunter2").open():
        pass  # pragma: no cover
    assert "hunter2" not in str(caught.value)


def test_the_certificate_is_verified_by_default(greenmail) -> None:
    """Without the test's context, the self-signed certificate is refused."""
    config = ImapConfig(
        host="127.0.0.1",
        port=greenmail.imaps_port,
        username=greenmail.user,
        password=greenmail.password,
        timeout=10,
    )
    with pytest.raises(MailError, match="CERTIFICATE_VERIFY_FAILED"), ImapSource(config).open():
        pass  # pragma: no cover
