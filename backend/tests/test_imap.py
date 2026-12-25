"""The IMAP source, against an in-memory imitation of an IMAP server and imaplib's client.

``FakeServer`` holds the folders and messages and records every command; ``FakeServer.client``
stands in for ``imaplib.IMAP4`` and ``IMAP4_SSL``, taking arguments as imaplib does, quoted folder
names included. A real server is exercised by tests/integration/test_imap_greenmail.py.
"""

from __future__ import annotations

import imaplib
import logging
import re
import ssl
from dataclasses import dataclass, field
from datetime import date

import pytest

from dmarc_dashboard.mail import imap
from dmarc_dashboard.mail.base import (
    AfterFetch,
    Cursor,
    FolderCount,
    MailAuthError,
    MailError,
    MessageKey,
)
from dmarc_dashboard.mail.imap import (
    ImapConfig,
    ImapSource,
    encode_folder,
    imap_date,
    quote,
)

PASSWORD = "s3cret-pass"


@dataclass
class Message:
    """One stored message."""

    uid: int
    raw: bytes
    received: date
    flags: set[str] = field(default_factory=set)


@dataclass
class Folder:
    """One stored folder."""

    uidvalidity: int
    messages: list[Message] = field(default_factory=list)
    next_uid: int = 1


def unquote(arg: str) -> str:
    """The text of an IMAP quoted string."""
    assert arg.startswith('"') and arg.endswith('"'), arg
    return re.sub(r"\\(.)", r"\1", arg[1:-1])


class FakeServer:
    """Folders, keyed by their modified UTF-7 names, and the commands sent to them."""

    def __init__(self) -> None:
        """An empty INBOX, and a server that has MOVE and UIDPLUS."""
        self.folders: dict[str, Folder] = {"INBOX": Folder(uidvalidity=1)}
        self.capabilities = ["IMAP4REV1", "MOVE", "UIDPLUS"]
        self.log: list[tuple] = []
        self.connections: list[FakeClient] = []
        #: Exceptions to raise, by method name ("__init__", "login", "select", "uid FETCH", ...).
        self.raises: dict[str, BaseException] = {}
        #: Tagged responses to return instead of the normal one, by method or UID command name.
        self.responses: dict[str, tuple[str, list]] = {}
        self.uidvalidity_missing = False
        self.extra_fetch_items: list = []

    def add(self, folder: str, raw: bytes, received: date = date(2026, 3, 1)) -> int:
        """Deliver ``raw`` to ``folder`` (a decoded name); its UID."""
        box = self.folders.setdefault(encode_folder(folder), Folder(uidvalidity=7))
        uid = box.next_uid
        box.next_uid += 1
        box.messages.append(Message(uid, raw, received))
        return uid

    def box(self, folder: str) -> Folder:
        """The folder with the decoded name ``folder``."""
        return self.folders[encode_folder(folder)]

    def client(self, host: str, port: int, **kwargs: object) -> FakeClient:
        """Connect, the way ``imaplib.IMAP4(host, port, timeout=...)`` does."""
        self.log.append(("connect", host, port, kwargs))
        self._maybe_raise("__init__")
        conn = FakeClient(self)
        self.connections.append(conn)
        return conn

    def _maybe_raise(self, name: str) -> None:
        """Raise the exception configured for ``name``, if any."""
        if name in self.raises:
            raise self.raises[name]

    def commands(self, name: str) -> list[tuple]:
        """The logged commands called ``name``."""
        return [entry for entry in self.log if entry[0] == name]


class FakeClient:
    """The subset of ``imaplib.IMAP4`` the source uses."""

    def __init__(self, server: FakeServer) -> None:
        """A connection to ``server``, with nothing selected."""
        self.server = server
        self.selected: Folder | None = None
        self.readonly = True
        self.untagged: dict[str, list] = {}
        self.closed = False

    def _call(self, name: str, *args: object) -> tuple[str, list] | None:
        """Log the call, raise or answer as configured, else None for the normal answer."""
        self.server.log.append((name, *args))
        self.server._maybe_raise(name)
        return self.server.responses.get(name)

    @property
    def capabilities(self) -> tuple[str, ...]:
        """The capabilities announced at connection, as :mod:`imaplib` keeps them."""
        return tuple(self.server.capabilities)

    def starttls(self, ssl_context: ssl.SSLContext | None = None) -> tuple[str, list]:
        """Encrypt the connection."""
        return self._call("starttls", ssl_context) or ("OK", [b"Begin TLS"])

    def login(self, user: str, password: str) -> tuple[str, list]:
        """Log in, or raise imaplib's error as a refused LOGIN does."""
        canned = self._call("login", user, password)
        if canned is not None or password != PASSWORD:
            raise imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Invalid credentials")
        return "OK", [b"LOGIN completed"]

    def authenticate(self, mechanism: str, authobject) -> tuple[str, list]:
        """Log in with SASL, accepting only PLAIN with the right password."""
        response = authobject(b"")
        self._call("authenticate", mechanism, response)
        if response.split(b"\0")[-1] != PASSWORD.encode() and mechanism == "PLAIN":
            raise imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Invalid credentials")
        return "OK", [b"AUTHENTICATE completed"]

    def capability(self) -> tuple[str, list]:
        """The server's capabilities."""
        return self._call("capability") or ("OK", [" ".join(self.server.capabilities).encode()])

    def select(self, mailbox: str, readonly: bool = False) -> tuple[str, list]:
        """SELECT or EXAMINE a folder, keeping its UIDVALIDITY for ``response``."""
        self.untagged = {}
        canned = self._call("select", unquote(mailbox), readonly)
        if canned is not None:
            return canned
        box = self.server.folders.get(unquote(mailbox))
        if box is None:
            self.selected = None
            return "NO", [b"[NONEXISTENT] Unknown Mailbox"]
        self.selected, self.readonly = box, readonly
        if not self.server.uidvalidity_missing:
            self.untagged["UIDVALIDITY"] = [str(box.uidvalidity).encode()]
        return "OK", [str(len(box.messages)).encode()]

    def response(self, code: str) -> tuple[str, list]:
        """An untagged response code's data, as imaplib keeps it."""
        return code, self.untagged.pop(code, [None])

    def uid(self, command: str, *args: str) -> tuple[str, list]:
        """A UID command against the selected folder."""
        canned = self._call(f"uid {command}", *args)
        if canned is not None:
            return canned
        assert self.selected is not None, "UID command with no folder selected"
        if command != "SEARCH" and command != "FETCH":
            assert not self.readonly, f"UID {command} on a read-only folder"
        return getattr(self, f"_uid_{command.lower()}")(*args)

    def _uid_search(self, *criteria: str) -> tuple[str, list]:
        """UIDs matching ALL, SINCE, UID n:* and FROM "x"; n:* includes the highest UID."""
        assert self.selected is not None
        messages = list(self.selected.messages)
        text = " ".join(criteria)
        if match := re.search(r"SINCE (\d\d-\w{3}-\d{4})", text):
            since = _parse_imap_date(match.group(1))
            messages = [m for m in messages if m.received >= since]
        if match := re.search(r"UID (\d+):\*", text):
            low = int(match.group(1))
            ranged = [m for m in messages if m.uid >= low]
            messages = ranged or messages[-1:]
        if match := re.search(r'FROM "([^"]*)"', text):
            messages = [m for m in messages if match.group(1).encode() in m.raw]
        uids = " ".join(str(m.uid) for m in reversed(messages))
        return "OK", [uids.encode()]

    def _find(self, uid: str) -> Message | None:
        """The selected folder's message ``uid``."""
        assert self.selected is not None
        return next((m for m in self.selected.messages if m.uid == int(uid)), None)

    def _uid_fetch(self, uid: str, parts: str) -> tuple[str, list]:
        """The whole message; BODY[] (rather than BODY.PEEK[]) would set \\Seen."""
        message = self._find(uid)
        items = list(self.server.extra_fetch_items)
        if message is not None:
            if "PEEK" not in parts:
                message.flags.add("\\Seen")
            header = f"1 (UID {uid} BODY[] {{{len(message.raw)}}}".encode()
            items += [(header, message.raw), b")"]
        return "OK", items or [None]

    def _uid_store(self, uid: str, op: str, flags: str) -> tuple[str, list]:
        """Add flags."""
        assert op == "+FLAGS"
        message = self._find(uid)
        assert message is not None
        message.flags.update(flags.strip("()").split())
        return "OK", [b"STORE completed"]

    def _target(self, mailbox: str) -> Folder | None:
        """The folder a COPY or MOVE names."""
        return self.server.folders.get(unquote(mailbox))

    def _uid_copy(self, uid: str, mailbox: str) -> tuple[str, list]:
        """Copy a message, failing like a server when the target is missing."""
        target = self._target(mailbox)
        if target is None:
            return "NO", [b"[TRYCREATE] Mailbox doesn't exist"]
        message = self._find(uid)
        assert message is not None
        target.messages.append(Message(target.next_uid, message.raw, message.received))
        target.next_uid += 1
        return "OK", [b"COPY completed"]

    def _uid_move(self, uid: str, mailbox: str) -> tuple[str, list]:
        """Copy and remove a message."""
        typ, data = self._uid_copy(uid, mailbox)
        if typ == "OK":
            assert self.selected is not None
            self.selected.messages = [m for m in self.selected.messages if m.uid != int(uid)]
        return typ, data

    def _uid_expunge(self, uid: str) -> tuple[str, list]:
        """Remove message ``uid`` if it is flagged \\Deleted."""
        assert self.selected is not None
        self.selected.messages = [
            m for m in self.selected.messages if not (m.uid == int(uid) and "\\Deleted" in m.flags)
        ]
        return "OK", [b"EXPUNGE completed"]

    def logout(self) -> tuple[str, list]:
        """Log out and close."""
        self._call("logout")
        self.closed = True
        return "BYE", [b"Logging out"]

    def shutdown(self) -> None:
        """Close the socket."""
        self._call("shutdown")
        self.closed = True


def _parse_imap_date(text: str) -> date:
    """The date in an IMAP date such as ``01-Jan-2026``."""
    day, month, year = text.split("-")
    return date(int(year), imap._MONTHS.index(month) + 1, int(day))


def make_config(**overrides: object) -> ImapConfig:
    """Settings for mail.example.com, with ``overrides``."""
    values: dict = {"host": "mail.example.com", "username": "reports@example.com"}
    values["password"] = PASSWORD
    values.update(overrides)
    return ImapConfig(**values)


@pytest.fixture
def server() -> FakeServer:
    """An empty fake server."""
    return FakeServer()


def source(server: FakeServer, **overrides: object) -> ImapSource:
    """A source whose client classes are the fake's."""
    return ImapSource(make_config(**overrides), imap4=server.client, imap4_ssl=server.client)


def source_for(server: FakeServer, config: ImapConfig) -> ImapSource:
    """A source for ``config`` whose client classes are the fake's."""
    return ImapSource(config, imap4=server.client, imap4_ssl=server.client)


def message(subject: str) -> bytes:
    """A small RFC 5322 message."""
    return f"From: dmarc@example.net\r\nSubject: {subject}\r\n\r\nbody\r\n".encode()


# --- Encoding helpers -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "encoded"),
    [
        ("INBOX", "INBOX"),
        ("DMARC reports", "DMARC reports"),
        ("[Gmail]/All Mail", "[Gmail]/All Mail"),
        ("Tom & Jerry", "Tom &- Jerry"),
        ("~peter/mail/台北/日本語", "~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
        ("Poročila", "Poro&AQ0-ila"),
        ("Entwürfe ö", "Entw&APw-rfe &APY-"),
        ("Relatórios", "Relat&APM-rios"),
        ("😀", "&2D3eAA-"),
        ("", ""),
    ],
)
def test_encode_folder(name: str, encoded: str) -> None:
    """Folder names follow RFC 3501's modified UTF-7, including its own example."""
    assert encode_folder(name) == encoded


def test_quote_escapes_quotes_and_backslashes() -> None:
    """A quoted string escapes the two characters that end or escape it."""
    assert quote('a "b" \\c') == '"a \\"b\\" \\\\c"'


def test_imap_date_ignores_the_locale() -> None:
    """Dates use English month abbreviations and a two-digit day."""
    assert imap_date(date(2026, 1, 5)) == "05-Jan-2026"
    assert imap_date(date(2026, 12, 31)) == "31-Dec-2026"


# --- Configuration --------------------------------------------------------------------------


def test_config_defaults_and_hides_the_password() -> None:
    """Implicit TLS on 993 with a 30-second timeout, and no password in the repr."""
    config = make_config()
    assert (config.port, config.security, config.timeout, config.search) == (993, "tls", 30, None)
    assert PASSWORD not in repr(config)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"host": ""}, "host is empty"),
        ({"security": "plain"}, "Unknown IMAP security"),
        ({"port": 0}, "out of range"),
        ({"port": 65536}, "out of range"),
        ({"timeout": 0}, "timeout must be positive"),
        ({"search": 'FROM "a"\r\nDELETE INBOX'}, "one line"),
        ({"search": "SUBJECT Poročilo"}, "printable ASCII"),
        ({"search": ""}, "printable ASCII"),
    ],
)
def test_config_rejects(overrides: dict, message: str) -> None:
    """Settings that cannot work are refused when they are made."""
    with pytest.raises(ValueError, match=message):
        make_config(**overrides)


def test_config_accepts_the_edges() -> None:
    """Ports 1 and 65535 and one-line criteria are fine."""
    make_config(port=1, search='FROM "dmarc"')
    make_config(port=65535, security="starttls")


# --- Connecting and logging in --------------------------------------------------------------


def test_tls_connects_with_a_verifying_context_and_logs_out(server: FakeServer) -> None:
    """Implicit TLS passes the default context, which checks the certificate and host name."""
    with source(server, timeout=12).open():
        pass
    _, host, port, kwargs = server.log[0]
    assert (host, port, kwargs["timeout"]) == ("mail.example.com", 993, 12)
    context = kwargs["ssl_context"]
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert server.commands("login") == [("login", "reports@example.com", PASSWORD)]
    assert server.commands("starttls") == []
    assert server.connections[0].closed and server.commands("logout")


def test_starttls_upgrades_before_logging_in(server: FakeServer) -> None:
    """STARTTLS connects in the clear and encrypts before the credentials are sent."""
    plain: list = []

    def imap4(host: str, port: int, **kwargs: object) -> object:
        plain.append(kwargs)
        return server.client(host, port, **kwargs)

    config = make_config(security="starttls", port=143)
    with ImapSource(config, imap4=imap4, imap4_ssl=_unused).open():
        pass
    assert plain == [{"timeout": 30}]
    names = [entry[0] for entry in server.log]
    assert names.index("starttls") < names.index("login")
    assert server.commands("starttls")[0][1].verify_mode == ssl.CERT_REQUIRED


def _unused(*args: object, **kwargs: object) -> object:
    """A client class that must not be used."""
    raise AssertionError("the wrong client class was used")


def test_an_injected_context_is_used(server: FakeServer) -> None:
    """The test-only context replaces the default one."""
    context = ssl.create_default_context()
    with ImapSource(
        make_config(), imap4=_unused, imap4_ssl=server.client, ssl_context=context
    ).open():
        pass
    assert server.log[0][3]["ssl_context"] is context


@pytest.mark.parametrize(
    "error",
    [
        ConnectionRefusedError(61, "Connection refused"),
        TimeoutError("timed out"),
        ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate"),
        imaplib.IMAP4.error("server greeting was not OK"),
    ],
)
def test_connection_failures_are_mail_errors(server: FakeServer, error: Exception) -> None:
    """Whatever stops the connection becomes a MailError naming the host."""
    server.raises["__init__"] = error
    with (
        pytest.raises(MailError, match=r"Connecting to mail\.example\.com:993") as caught,
        source(server).open(),
    ):
        pass  # pragma: no cover
    assert not isinstance(caught.value, MailAuthError)


def test_starttls_failure_is_a_mail_error_and_closes(server: FakeServer) -> None:
    """A server without STARTTLS fails the connection, which is still closed."""
    server.raises["starttls"] = imaplib.IMAP4.abort("TLS not supported by server")
    with (
        pytest.raises(MailError, match="with STARTTLS: TLS not supported by server"),
        source(server, security="starttls").open(),
    ):
        pass  # pragma: no cover
    assert server.commands("login") == []
    assert server.connections[0].closed


def test_wrong_password_is_an_auth_error(server: FakeServer) -> None:
    """A refused LOGIN is a MailAuthError, and the connection is closed."""
    with (
        pytest.raises(MailAuthError, match="AUTHENTICATIONFAILED") as caught,
        source(server, password="wrong").open(),
    ):
        pass  # pragma: no cover
    assert "wrong" not in str(caught.value)
    assert "reports@example.com" in str(caught.value)
    assert server.connections[0].closed


def test_a_server_refusing_plaintext_login_is_told_to_use_encryption(server: FakeServer) -> None:
    """LOGINDISABLED is not a credentials problem: nothing is sent and the fix is TLS."""
    server.capabilities = ["IMAP4rev1", "LoginDisabled", "STARTTLS"]
    with (
        pytest.raises(MailError, match=r"refuses plaintext login .*LOGINDISABLED.*TLS") as caught,
        source(server, security="starttls").open(),
    ):
        pass  # pragma: no cover
    assert not isinstance(caught.value, MailAuthError)
    assert server.commands("login") == server.commands("authenticate") == []
    assert server.connections[0].closed


def test_the_password_is_scrubbed_from_a_server_message(server: FakeServer) -> None:
    """Even a server that echoes the password does not get it into the error."""
    server.raises["login"] = imaplib.IMAP4.error(f"LOGIN reports {PASSWORD} rejected")
    with pytest.raises(MailAuthError) as caught, source(server).open():
        pass  # pragma: no cover
    assert PASSWORD not in str(caught.value)
    assert "***" in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


@pytest.mark.parametrize(
    "error", [imaplib.IMAP4.abort("socket error: EOF"), ConnectionResetError(54, "reset")]
)
def test_a_dropped_login_is_a_mail_error(server: FakeServer, error: Exception) -> None:
    """A connection lost during login is not a credentials problem."""
    server.raises["login"] = error
    with (
        pytest.raises(MailError, match="Logging in to mail.example.com") as caught,
        source(server).open(),
    ):
        pass  # pragma: no cover
    assert not isinstance(caught.value, MailAuthError)


def test_non_ascii_credentials_use_authenticate_plain(server: FakeServer) -> None:
    """LOGIN cannot carry UTF-8, so such credentials go by AUTHENTICATE PLAIN."""
    config = make_config(username="poročila@example.com")
    with ImapSource(config, imap4=server.client, imap4_ssl=server.client).open():
        pass
    expected = f"\0poročila@example.com\0{PASSWORD}".encode()
    assert server.commands("authenticate") == [("authenticate", "PLAIN", expected)]
    assert server.commands("login") == []


def test_a_non_ascii_password_uses_authenticate_plain(server: FakeServer) -> None:
    """A non-ASCII password alone is enough to need PLAIN, and its refusal is an auth error."""
    with pytest.raises(MailAuthError), source(server, password="geslo-čšž").open():
        pass  # pragma: no cover
    assert server.commands("authenticate")[0][1] == "PLAIN"


def test_a_capability_failure_is_a_mail_error(server: FakeServer) -> None:
    """A connection lost right after login is reported and still closed."""
    server.raises["capability"] = imaplib.IMAP4.abort("socket error: EOF")
    with pytest.raises(MailError, match="capabilities"), source(server).open():
        pass  # pragma: no cover
    assert server.connections[0].closed


def test_a_broken_logout_falls_back_to_closing_the_socket(server: FakeServer) -> None:
    """A logout that fails still closes the socket, and a failing close is ignored."""
    server.raises["logout"] = imaplib.IMAP4.abort("socket error: broken pipe")
    with source(server).open():
        pass
    assert server.commands("shutdown")
    server.raises["shutdown"] = OSError("bad file descriptor")
    with source(server).open():
        pass


def test_the_caller_s_exception_still_logs_out(server: FakeServer) -> None:
    """An error in the caller's block propagates after the connection is closed."""
    with pytest.raises(KeyError), source(server).open():
        raise KeyError("caller")
    assert server.connections[0].closed


# --- Reading --------------------------------------------------------------------------------


def test_reads_every_message_oldest_first_without_changing_anything(server: FakeServer) -> None:
    """With no cursor, a folder is read from its start, read-only, with BODY.PEEK[]."""
    for n in range(3):
        server.add("INBOX", message(f"report {n}"))
    with source(server).open() as session:
        messages = list(session.new_messages("INBOX", None, None))
    assert [m.key for m in messages] == [MessageKey("INBOX", 1, uid) for uid in (1, 2, 3)]
    assert messages[0].raw == message("report 0")
    assert server.commands("select") == [("select", "INBOX", True)]
    assert server.commands("uid SEARCH") == [("uid SEARCH", "ALL")]
    assert all(args[2] == "(BODY.PEEK[])" for args in server.commands("uid FETCH"))
    assert all(not m.flags for m in server.box("INBOX").messages)


def test_folders_with_spaces_and_non_ascii_names_are_encoded(server: FakeServer) -> None:
    """The folder is sent in modified UTF-7, quoted, and reported by its own name."""
    server.add("DMARC poročila", message("one"))
    with source(server).open() as session:
        (only,) = session.new_messages("DMARC poročila", None, None)
    assert only.key.folder == "DMARC poročila"
    assert server.commands("select") == [("select", "DMARC poro&AQ0-ila", True)]


def test_since_limits_a_read_from_the_start(server: FakeServer) -> None:
    """``since`` becomes SINCE, in IMAP's date form."""
    server.add("INBOX", message("old"), received=date(2026, 1, 31))
    server.add("INBOX", message("new"), received=date(2026, 2, 1))
    with source(server).open() as session:
        messages = list(session.new_messages("INBOX", None, date(2026, 2, 1)))
    assert [m.key.uid for m in messages] == [2]
    assert server.commands("uid SEARCH") == [("uid SEARCH", "SINCE 01-Feb-2026")]


def test_the_configured_criteria_are_added(server: FakeServer) -> None:
    """The extra criteria join every search, a start-of-folder one and a cursor's."""
    server.add("INBOX", message("one"))
    server.add("INBOX", b"From: someone@example.org\r\n\r\nhello\r\n")
    with source(server, search='FROM "dmarc"').open() as session:
        assert [m.key.uid for m in session.new_messages("INBOX", None, None)] == [1]
        list(session.new_messages("INBOX", Cursor(1, 1), date(2026, 1, 1)))
    assert server.commands("uid SEARCH") == [
        ("uid SEARCH", 'FROM "dmarc"'),
        ("uid SEARCH", "UID 2:*", 'FROM "dmarc"'),
    ]


def test_a_cursor_returns_only_newer_messages(server: FakeServer) -> None:
    """A matching cursor searches past its UID and ignores ``since``."""
    for n in range(4):
        server.add("INBOX", message(f"r{n}"))
    with source(server).open() as session:
        messages = list(session.new_messages("INBOX", Cursor(1, 2), date(2030, 1, 1)))
    assert [m.key.uid for m in messages] == [3, 4]
    assert server.commands("uid SEARCH") == [("uid SEARCH", "UID 3:*")]


def test_a_cursor_at_the_end_returns_nothing(server: FakeServer) -> None:
    """``n:*`` matches the highest UID even below ``n``; it is not handed out again."""
    server.add("INBOX", message("r1"))
    server.add("INBOX", message("r2"))
    with source(server).open() as session:
        assert list(session.new_messages("INBOX", Cursor(1, 2), None)) == []
    assert server.commands("uid FETCH") == []


def test_a_changed_uidvalidity_reads_from_the_start(server: FakeServer) -> None:
    """A cursor from before a UIDVALIDITY reset is ignored, with ``since`` applying."""
    server.add("INBOX", message("r1"), received=date(2026, 1, 1))
    server.add("INBOX", message("r2"), received=date(2026, 6, 1))
    with source(server).open() as session:
        messages = list(session.new_messages("INBOX", Cursor(99, 2), date(2026, 5, 1)))
    assert [m.key for m in messages] == [MessageKey("INBOX", 1, 2)]


def test_an_empty_folder_yields_nothing(server: FakeServer) -> None:
    """A search with no results is an empty data line."""
    with source(server).open() as session:
        assert list(session.new_messages("INBOX", None, None)) == []


def test_a_missing_folder_is_a_mail_error(server: FakeServer) -> None:
    """Reading a folder that does not exist fails with its name."""
    with (
        source(server).open() as session,
        pytest.raises(MailError, match="'Nope' does not exist"),
    ):
        list(session.new_messages("Nope", None, None))


def test_a_folder_without_uidvalidity_is_a_mail_error(server: FakeServer) -> None:
    """Without UIDVALIDITY a cursor would mean nothing, so the folder is not read."""
    server.uidvalidity_missing = True
    with source(server).open() as session, pytest.raises(MailError, match="no UIDVALIDITY"):
        list(session.new_messages("INBOX", None, None))


def test_a_message_expunged_meanwhile_is_skipped(server: FakeServer) -> None:
    """A UID that FETCH no longer finds is passed over."""
    server.add("INBOX", message("r1"))
    server.add("INBOX", message("r2"))
    with source(server).open() as session:
        messages = session.new_messages("INBOX", None, None)
        first = next(messages)
        server.box("INBOX").messages.pop()
        assert first.key.uid == 1
        assert list(messages) == []


def test_unrelated_fetch_responses_are_ignored(server: FakeServer) -> None:
    """Untagged flag updates and another message's data do not stand in for the one asked."""
    server.add("INBOX", message("wanted"))
    server.extra_fetch_items = [b"5 (FLAGS (\\Seen))", (b"9 (UID 42 BODY[] {5}", b"other")]
    with source(server).open() as session:
        (only,) = session.new_messages("INBOX", None, None)
    assert only.raw == message("wanted")


def test_fetch_data_without_a_uid_is_taken_as_the_message(server: FakeServer) -> None:
    """A server that leaves UID out of the header still answers for the UID asked."""
    server.add("INBOX", message("r1"))
    server.responses["uid FETCH"] = ("OK", [(b"1 (BODY[] {7}", b"payload"), b")"])
    with source(server).open() as session:
        (only,) = session.new_messages("INBOX", None, None)
    assert only.raw == b"payload"


def test_a_refused_fetch_is_a_mail_error(server: FakeServer) -> None:
    """A NO to FETCH carries the server's explanation."""
    server.add("INBOX", message("r1"))
    server.responses["uid FETCH"] = ("NO", [b"[UNAVAILABLE] try later"])
    with (
        source(server).open() as session,
        pytest.raises(MailError, match=r"Fetching message 1: \[UNAVAILABLE\] try later"),
    ):
        list(session.new_messages("INBOX", None, None))


def test_a_refused_search_without_details_is_a_mail_error(server: FakeServer) -> None:
    """A NO with no text still makes a readable error."""
    server.responses["uid SEARCH"] = ("NO", [])
    with (
        source(server).open() as session,
        pytest.raises(MailError, match="Searching: no details"),
    ):
        list(session.new_messages("INBOX", None, None))


@pytest.mark.parametrize(
    "error", [imaplib.IMAP4.abort("socket error: EOF"), TimeoutError("timed out")]
)
def test_a_lost_connection_while_reading_is_a_mail_error(
    server: FakeServer, error: Exception
) -> None:
    """Network and protocol failures mid-read become MailErrors."""
    server.add("INBOX", message("r1"))
    server.raises["uid FETCH"] = error
    with (
        source(server).open() as session,
        pytest.raises(MailError, match="Fetching message 1") as caught,
    ):
        list(session.new_messages("INBOX", None, None))
    assert caught.value.__cause__ is error


def test_a_lost_connection_while_selecting_is_a_mail_error(server: FakeServer) -> None:
    """SELECT failing at the socket is reported with the folder."""
    server.raises["select"] = ConnectionResetError(54, "Connection reset by peer")
    with (
        source(server).open() as session,
        pytest.raises(MailError, match="Opening 'INBOX': .*reset by peer"),
    ):
        list(session.new_messages("INBOX", None, None))


def test_a_long_server_message_is_shortened(server: FakeServer) -> None:
    """Error details stay one short line."""
    server.responses["uid SEARCH"] = ("NO", [b"x" * 500 + b"\r\nmore"])
    with source(server).open() as session, pytest.raises(MailError) as caught:
        list(session.new_messages("INBOX", None, None))
    text = str(caught.value)
    assert text.endswith("…") and len(text) < 230 and "\n" not in text


def test_a_str_detail_is_described() -> None:
    """Details that are already text pass through, and an exception with no text is named."""
    config = make_config()
    assert imap._describe(config, "plain words") == "plain words"
    assert imap._describe(config, TimeoutError()) == "TimeoutError"
    assert imap._describe(make_config(password=""), b"no password set") == "no password set"


def test_reading_returns_to_its_folder_after_an_action_elsewhere(server: FakeServer) -> None:
    """Moving a message mid-read selects its folder read-write; reading carries on there."""
    server.add("INBOX", message("r1"))
    server.add("INBOX", message("r2"))
    server.folders["Archive"] = Folder(uidvalidity=3)
    with source(server).open() as session:
        messages = session.new_messages("INBOX", None, None)
        first = next(messages)
        session.after_fetch(first.key, AfterFetch.MOVE, "Archive")
        rest = list(messages)
    assert [m.key.uid for m in rest] == [2]
    assert server.commands("select") == [("select", "INBOX", True), ("select", "INBOX", False)]


def test_another_folder_in_between_reselects_the_one_being_read(server: FakeServer) -> None:
    """Interleaving two folders' reads selects each again before fetching from it."""
    server.add("INBOX", message("a1"))
    server.add("INBOX", message("a2"))
    server.add("Other", message("b1"))
    with source(server).open() as session:
        inbox = session.new_messages("INBOX", None, None)
        next(inbox)
        assert len(list(session.new_messages("Other", None, None))) == 1
        assert [m.key.uid for m in inbox] == [2]
    selects = [args[1] for args in server.commands("select")]
    assert selects == ["INBOX", "Other", "INBOX"]


def test_a_reset_during_a_read_stops_it(server: FakeServer) -> None:
    """A folder whose UIDVALIDITY changes mid-read raises rather than fetching stale UIDs."""
    server.add("INBOX", message("a1"))
    server.add("INBOX", message("a2"))
    server.add("Other", message("b1"))
    with source(server).open() as session:
        inbox = session.new_messages("INBOX", None, None)
        next(inbox)
        list(session.new_messages("Other", None, None))
        server.box("INBOX").uidvalidity = 2
        with pytest.raises(MailError, match="was reset"):
            next(inbox)


# --- After fetching -------------------------------------------------------------------------


def _read_one(server: FakeServer, session: imap.ImapSession, folder: str = "INBOX") -> MessageKey:
    """Read ``folder`` and return the first message's key."""
    return next(iter(session.new_messages(folder, None, None))).key


def test_leave_sends_nothing(server: FakeServer) -> None:
    """LEAVE neither selects read-write nor sends any command."""
    server.add("INBOX", message("r1"))
    with source(server).open() as session:
        key = _read_one(server, session)
        before = len(server.log)
        session.after_fetch(key, AfterFetch.LEAVE, "Archive")
        assert len(server.log) == before
    assert server.box("INBOX").messages[0].flags == set()


def test_mark_read_sets_seen_in_a_writable_folder(server: FakeServer) -> None:
    """MARK_READ re-selects read-write once and stores \\Seen by UID."""
    server.add("INBOX", message("r1"))
    server.add("INBOX", message("r2"))
    with source(server).open() as session:
        for found in list(session.new_messages("INBOX", None, None)):
            session.after_fetch(found.key, AfterFetch.MARK_READ, None)
    assert [m.flags for m in server.box("INBOX").messages] == [{"\\Seen"}, {"\\Seen"}]
    assert server.commands("select") == [("select", "INBOX", True), ("select", "INBOX", False)]
    assert server.commands("uid STORE")[0] == ("uid STORE", "1", "+FLAGS", "(\\Seen)")


def test_move_uses_move_when_the_server_has_it(server: FakeServer) -> None:
    """With MOVE, one UID MOVE to the encoded, quoted target."""
    server.add("INBOX", message("r1"))
    server.folders[encode_folder("Poročila DMARC")] = Folder(uidvalidity=5)
    with source(server).open() as session:
        session.after_fetch(_read_one(server, session), AfterFetch.MOVE, "Poročila DMARC")
    assert server.commands("uid MOVE") == [("uid MOVE", "1", '"Poro&AQ0-ila DMARC"')]
    assert server.box("INBOX").messages == []
    assert len(server.box("Poročila DMARC").messages) == 1


def test_move_without_move_copies_deletes_and_expunges_by_uid(server: FakeServer) -> None:
    """With UIDPLUS but no MOVE: COPY, \\Deleted, then UID EXPUNGE of that message only."""
    server.capabilities = ["IMAP4REV1", "UIDPLUS"]
    server.add("INBOX", message("r1"))
    server.add("INBOX", message("r2"))
    server.box("INBOX").messages[1].flags.add("\\Deleted")
    server.folders["Archive"] = Folder(uidvalidity=3)
    with source(server).open() as session:
        session.after_fetch(_read_one(server, session), AfterFetch.MOVE, "Archive")
    assert [entry[0] for entry in server.log if entry[0].startswith("uid ")][-3:] == [
        "uid COPY",
        "uid STORE",
        "uid EXPUNGE",
    ]
    assert server.commands("uid EXPUNGE") == [("uid EXPUNGE", "1")]
    assert [m.uid for m in server.box("INBOX").messages] == [2]
    assert len(server.box("Archive").messages) == 1


def test_move_without_uidplus_never_expunges(server: FakeServer) -> None:
    """Without UIDPLUS the copy is flagged \\Deleted and left for the server to expunge."""
    server.capabilities = ["IMAP4REV1"]
    server.add("INBOX", message("r1"))
    server.folders["Archive"] = Folder(uidvalidity=3)
    with source(server).open() as session:
        session.after_fetch(_read_one(server, session), AfterFetch.MOVE, "Archive")
    assert server.commands("uid EXPUNGE") == []
    assert server.box("INBOX").messages[0].flags == {"\\Deleted"}
    assert len(server.box("Archive").messages) == 1


@pytest.mark.parametrize("capabilities", [["IMAP4REV1", "MOVE"], ["IMAP4REV1"]])
def test_moving_to_a_missing_folder_is_a_mail_error(
    server: FakeServer, capabilities: list[str]
) -> None:
    """A target that does not exist fails, and the message stays where it is."""
    server.capabilities = capabilities
    server.add("INBOX", message("r1"))
    with source(server).open() as session:
        key = _read_one(server, session)
        with pytest.raises(MailError, match=r"Moving message 1 to 'Gone'.*TRYCREATE"):
            session.after_fetch(key, AfterFetch.MOVE, "Gone")
    assert len(server.box("INBOX").messages) == 1
    assert server.box("INBOX").messages[0].flags == set()


@pytest.mark.parametrize("target", [None, ""])
def test_move_needs_a_target(server: FakeServer, target: str | None) -> None:
    """MOVE without a target is refused before anything is sent."""
    with source(server).open() as session, pytest.raises(MailError, match="needs a target"):
        session.after_fetch(MessageKey("INBOX", 1, 1), AfterFetch.MOVE, target)
    assert server.commands("select") == []


def test_a_reset_folder_is_left_alone(server: FakeServer, caplog) -> None:
    """After a UIDVALIDITY change the UID could be another message, so nothing is done."""
    server.add("INBOX", message("r1"))
    with source(server).open() as session, caplog.at_level(logging.WARNING):
        session.after_fetch(MessageKey("INBOX", 999, 1), AfterFetch.MARK_READ, None)
    assert server.commands("uid STORE") == []
    assert "UIDVALIDITY is 1, not 999" in caplog.text


def test_acting_in_a_missing_folder_is_a_mail_error(server: FakeServer) -> None:
    """The folder of the key must still exist."""
    with source(server).open() as session, pytest.raises(MailError, match="does not exist"):
        session.after_fetch(MessageKey("Gone", 1, 1), AfterFetch.MARK_READ, None)


# --- Counting -------------------------------------------------------------------------------


def test_count_reports_each_folder(server: FakeServer) -> None:
    """Existing folders are counted read-only; a missing one is reported, not raised."""
    server.add("INBOX", message("old"), received=date(2025, 12, 31))
    server.add("INBOX", message("new"), received=date(2026, 1, 1))
    server.add("[Gmail]/All Mail", message("any"))
    with source(server).open() as session:
        counts = session.count(["INBOX", "Missing", "[Gmail]/All Mail"], date(2026, 1, 1))
    assert counts == [
        FolderCount("INBOX", exists=True, candidates=1),
        FolderCount("Missing", exists=False, candidates=0),
        FolderCount("[Gmail]/All Mail", exists=True, candidates=1),
    ]
    assert all(args[2] is True for args in server.commands("select"))


def test_check_connection_logs_in_and_counts(monkeypatch, server: FakeServer) -> None:
    """The convenience wrapper opens a source, counts, and logs out."""
    monkeypatch.setattr(imap, "ImapSource", lambda config: source_for(server, config))
    server.add("INBOX", message("r1"))
    assert imap.check_connection(make_config(), ["INBOX"], None) == [
        FolderCount("INBOX", exists=True, candidates=1)
    ]
    assert server.connections[0].closed
