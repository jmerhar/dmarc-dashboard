"""Reading report mail over IMAP, with the standard library's :mod:`imaplib`.

A folder is examined read-only and its messages are fetched with ``BODY.PEEK[]``, so reading never
sets ``\\Seen`` or changes anything else. Only an after-fetch action other than ``LEAVE``
re-selects the folder read-write. Messages are identified by UID under the folder's UIDVALIDITY,
which is what lets the caller keep a cursor between rounds.

The connection is always encrypted, by implicit TLS or STARTTLS, and the server's certificate is
always verified against the system's trust store.
"""

from __future__ import annotations

import base64
import imaplib
import logging
import re
import ssl
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import date
from typing import Literal

from dmarc_dashboard.mail.base import (
    AfterFetch,
    Cursor,
    FolderCount,
    MailAuthError,
    MailError,
    MailMessage,
    MailSession,
    MailSource,
    MessageKey,
)

logger = logging.getLogger(__name__)

#: Month names as IMAP dates spell them, independent of the process's locale.
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
#: The longest server or socket message carried into a :class:`MailError`.
_DETAIL_LIMIT = 200
#: The UID in a FETCH response's header, such as ``b'3 (UID 17 BODY[] {512}'``.
_FETCH_UID = re.compile(rb"\bUID (\d+)")


@dataclass(frozen=True, kw_only=True)
class ImapConfig:
    """How to reach and log in to one IMAP mailbox.

    ``port`` defaults to 993, the implicit-TLS port; STARTTLS is usually offered on 143. ``search``
    is added to every SEARCH as extra criteria in IMAP syntax, such as ``FROM "dmarc"``.
    """

    host: str
    username: str
    password: str = field(repr=False)
    port: int = 993
    security: Literal["tls", "starttls"] = "tls"
    timeout: float = 30.0
    search: str | None = None

    def __post_init__(self) -> None:
        """Reject settings that could not make a working, encrypted connection."""
        if not self.host:
            raise ValueError("The IMAP host is empty.")
        if self.security not in ("tls", "starttls"):
            raise ValueError(f"Unknown IMAP security {self.security!r}: use tls or starttls.")
        if not 0 < self.port < 65536:
            raise ValueError(f"The IMAP port {self.port} is out of range.")
        if self.timeout <= 0:
            raise ValueError("The IMAP timeout must be positive.")
        # The criteria go into the command line as they are, which is one line of ASCII.
        if self.search is not None and not re.fullmatch(r"[\x20-\x7e]+", self.search):
            raise ValueError("The IMAP search criteria must be one line of printable ASCII.")


def encode_folder(name: str) -> str:
    """A folder name in IMAP's modified UTF-7 (RFC 3501 §5.1.3).

    Printable ASCII stands for itself except ``&``, which becomes ``&-``; every other run of
    characters becomes ``&``, the base64 of its UTF-16BE with ``,`` for ``/`` and no padding,
    and ``-``.
    """
    out: list[str] = []
    run: list[str] = []

    def flush() -> None:
        """Close the current run of non-ASCII characters, if there is one."""
        if run:
            encoded = base64.b64encode("".join(run).encode("utf-16-be"))
            out.append("&" + encoded.rstrip(b"=").replace(b"/", b",").decode("ascii") + "-")
            run.clear()

    for char in name:
        if "\x20" <= char <= "\x7e":
            flush()
            out.append("&-" if char == "&" else char)
        else:
            run.append(char)
    flush()
    return "".join(out)


def quote(text: str) -> str:
    """``text`` as an IMAP quoted string, which is how folder names with spaces are sent."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def imap_date(day: date) -> str:
    """``day`` in the form SEARCH takes, such as ``01-Jan-2026``."""
    return f"{day.day:02d}-{_MONTHS[day.month - 1]}-{day.year}"


@dataclass(frozen=True)
class _Selected:
    """The folder the connection has selected, how, and its UIDVALIDITY."""

    folder: str
    writable: bool
    uidvalidity: int


class ImapSession(MailSession):
    """One logged-in IMAP connection, created by :meth:`ImapSource.open`."""

    def __init__(self, conn: imaplib.IMAP4, config: ImapConfig, capabilities: set[str]) -> None:
        """Wrap ``conn``, logged in, with the capabilities it advertised after login."""
        self._conn = conn
        self._config = config
        self._capabilities = capabilities
        self._selected: _Selected | None = None

    def new_messages(
        self, folder: str, cursor: Cursor | None, since: date | None
    ) -> Iterator[MailMessage]:
        """The messages in ``folder`` past ``cursor``, oldest first, fetched one at a time.

        A cursor's range ``n:*`` always matches the folder's highest UID even when that is below
        ``n``, so the UIDs found are filtered to those past the cursor.
        """
        uidvalidity = self._select(folder, write=False)
        if cursor is not None and cursor.uidvalidity == uidvalidity:
            floor = cursor.last_uid
            criteria = [f"UID {floor + 1}:*"]
        else:
            floor = 0
            criteria = self._start(since)
        for uid in [uid for uid in self._search(criteria) if uid > floor]:
            raw = self._fetch(folder, uidvalidity, uid)
            if raw is not None:
                yield MailMessage(MessageKey(folder, uidvalidity, uid), raw)

    def after_fetch(self, key: MessageKey, action: AfterFetch, target: str | None) -> None:
        """Mark the message read or move it to ``target``; ``LEAVE`` sends nothing at all.

        A message is only touched while its folder's UIDVALIDITY is the one it was read under:
        after a reset the same UID can name a different message. Without the MOVE extension the
        message is copied and flagged ``\\Deleted``, and expunged by UID only when the server has
        UIDPLUS, because a plain EXPUNGE would also remove other messages flagged for deletion.
        """
        if action is AfterFetch.LEAVE:
            return
        if action is AfterFetch.MOVE and not target:
            raise MailError("Moving a message needs a target folder.")
        uidvalidity = self._select(key.folder, write=True)
        if uidvalidity != key.uidvalidity:
            logger.warning(
                "Left message %s in %r alone: the folder's UIDVALIDITY is %s, not %s",
                key.uid,
                key.folder,
                uidvalidity,
                key.uidvalidity,
            )
            return
        uid = str(key.uid)
        if action is AfterFetch.MARK_READ:
            self._ok(f"Marking message {uid} read", "STORE", uid, "+FLAGS", r"(\Seen)")
            return
        destination = quote(encode_folder(target or ""))
        what = f"Moving message {uid} to {target!r}"
        if "MOVE" in self._capabilities:
            self._ok(what, "MOVE", uid, destination)
            return
        self._ok(what, "COPY", uid, destination)
        self._ok(what, "STORE", uid, "+FLAGS", r"(\Deleted)")
        if "UIDPLUS" in self._capabilities:
            self._ok(what, "EXPUNGE", uid)

    def count(self, folders: list[str], since: date | None) -> list[FolderCount]:
        """Whether each folder exists and how many of its messages match the date and criteria.

        IMAP cannot tell reliably which messages carry a report attachment, so the count is of
        every message the fetcher would download; the attachments are looked at after that.
        """
        counts = []
        for folder in folders:
            if self._try_select(folder, write=False) is None:
                counts.append(FolderCount(folder, exists=False, candidates=0))
            else:
                found = len(self._search(self._start(since)))
                counts.append(FolderCount(folder, exists=True, candidates=found))
        return counts

    def _start(self, since: date | None) -> list[str]:
        """The criteria for reading a folder from its start."""
        return [f"SINCE {imap_date(since)}"] if since is not None else []

    def _search(self, criteria: list[str]) -> list[int]:
        """The UIDs matching ``criteria`` and the configured extra criteria, ascending."""
        if self._config.search:
            criteria = [*criteria, self._config.search]
        data = self._ok("Searching", "SEARCH", *(criteria or ["ALL"]))
        return sorted({int(uid) for line in data if line for uid in line.split()})

    def _fetch(self, folder: str, uidvalidity: int, uid: int) -> bytes | None:
        """The whole message ``uid`` without setting ``\\Seen``, or None if it is gone.

        The folder is re-selected if an after-fetch action in between selected another, and the
        read stops if its UIDVALIDITY changed meanwhile.
        """
        if self._select(folder, write=False) != uidvalidity:
            raise MailError(f"The folder {folder!r} was reset while it was being read.")
        data = self._ok(f"Fetching message {uid}", "FETCH", str(uid), "(BODY.PEEK[])")
        for item in data:
            if not isinstance(item, tuple):
                continue
            header, raw = item
            match = _FETCH_UID.search(header)
            if match is None or int(match.group(1)) == uid:
                return raw
        return None

    def _select(self, folder: str, write: bool) -> int:
        """Select ``folder`` unless it already is, as needed; its UIDVALIDITY."""
        uidvalidity = self._try_select(folder, write)
        if uidvalidity is None:
            raise MailError(f"The folder {folder!r} does not exist or cannot be opened.")
        return uidvalidity

    def _try_select(self, folder: str, write: bool) -> int | None:
        """Select ``folder``, read-write when ``write``; its UIDVALIDITY, or None if refused.

        A folder already selected is kept when it is writable or writing is not needed.
        """
        current = self._selected
        if current is not None and current.folder == folder and (current.writable or not write):
            return current.uidvalidity
        # A refused SELECT leaves no folder selected, so this is cleared before trying.
        self._selected = None
        with _guard(self._config, f"Opening {folder!r}"):
            typ, _ = self._conn.select(quote(encode_folder(folder)), readonly=not write)
            if typ != "OK":
                return None
            _, values = self._conn.response("UIDVALIDITY")
        if not values or values[-1] is None:
            raise MailError(f"The server sent no UIDVALIDITY for {folder!r}.")
        uidvalidity = int(values[-1])
        self._selected = _Selected(folder, write, uidvalidity)
        return uidvalidity

    def _ok(self, what: str, command: str, *args: str) -> list:
        """Send ``UID command args``; its data, or a :class:`MailError` naming ``what``."""
        with _guard(self._config, what):
            typ, data = self._conn.uid(command, *args)
        if typ != "OK":
            raise MailError(f"{what}: {_describe(self._config, _last(data))}")
        return data


class ImapSource(MailSource):
    """An IMAP mailbox, opened as a logged-in :class:`ImapSession`.

    ``imap4`` and ``imap4_ssl`` are the client classes, :mod:`imaplib`'s by default. ``ssl_context``
    is for tests against a server with a certificate of their own; everything else uses the
    default context, which verifies the certificate and the host name.
    """

    def __init__(
        self,
        config: ImapConfig,
        *,
        imap4: Callable[..., imaplib.IMAP4] = imaplib.IMAP4,
        imap4_ssl: Callable[..., imaplib.IMAP4] = imaplib.IMAP4_SSL,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        """Keep the settings; nothing connects until :meth:`open`."""
        self._config = config
        self._imap4 = imap4
        self._imap4_ssl = imap4_ssl
        self._ssl_context = ssl_context

    def open(self) -> AbstractContextManager[ImapSession]:
        """Connect and log in; raises :class:`MailAuthError` or :class:`MailError`."""
        return self._session()

    @contextmanager
    def _session(self) -> Iterator[ImapSession]:
        """Connect, encrypt, log in, and log out however the caller's block ends.

        Logging out without CLOSE leaves messages flagged ``\\Deleted`` by others where they are.
        """
        config = self._config
        context = self._ssl_context or ssl.create_default_context()
        where = f"Connecting to {config.host}:{config.port}"
        with _guard(config, where):
            if config.security == "tls":
                conn = self._imap4_ssl(
                    config.host, config.port, ssl_context=context, timeout=config.timeout
                )
            else:
                conn = self._imap4(config.host, config.port, timeout=config.timeout)
        try:
            if config.security == "starttls":
                with _guard(config, f"{where} with STARTTLS"):
                    conn.starttls(ssl_context=context)
            _login(conn, config)
            with _guard(config, "Reading the server's capabilities"):
                _, data = conn.capability()
            capabilities = {cap.upper() for line in data if line for cap in line.decode().split()}
            yield ImapSession(conn, config, capabilities)
        finally:
            _close(conn)


def check_connection(
    config: ImapConfig, folders: list[str], since: date | None
) -> list[FolderCount]:
    """Log in and count each folder, for a settings page's connection test."""
    with ImapSource(config).open() as session:
        return session.count(folders, since)


def _login(conn: imaplib.IMAP4, config: ImapConfig) -> None:
    """Log in with LOGIN, or with AUTHENTICATE PLAIN when the credentials are not ASCII.

    LOGIN can only carry ASCII; PLAIN carries UTF-8. Any refusal is a :class:`MailAuthError`
    except a dropped connection, which is a :class:`MailError`. So is a server announcing
    LOGINDISABLED, which refuses plaintext login on the connection whatever the credentials:
    the credentials are not sent, and the error says to connect with TLS.
    """
    if "LOGINDISABLED" in {cap.upper() for cap in conn.capabilities}:
        raise MailError(
            f"{config.host} refuses plaintext login on this connection (LOGINDISABLED); "
            "connect with TLS, or with STARTTLS where the server offers it."
        )
    try:
        if config.username.isascii() and config.password.isascii():
            conn.login(config.username, config.password)
        else:
            credentials = f"\0{config.username}\0{config.password}".encode()
            conn.authenticate("PLAIN", lambda _: credentials)
    except (imaplib.IMAP4.abort, OSError) as exc:
        detail = _describe(config, exc)
        raise MailError(f"Logging in to {config.host}: {detail}") from None
    except imaplib.IMAP4.error as exc:
        detail = _describe(config, exc)
        raise MailAuthError(
            f"{config.host} refused the login for {config.username}: {detail}"
        ) from None


def _close(conn: imaplib.IMAP4) -> None:
    """Log out, or at least close the socket when the connection is already broken."""
    try:
        conn.logout()
    except imaplib.IMAP4.error, OSError:
        with suppress(OSError):
            conn.shutdown()


@contextmanager
def _guard(config: ImapConfig, what: str) -> Iterator[None]:
    """Turn a protocol or network failure inside the block into a :class:`MailError`."""
    try:
        yield
    except (imaplib.IMAP4.error, OSError) as exc:
        raise MailError(f"{what}: {_describe(config, exc)}") from exc


def _last(data: list) -> object:
    """The last line of a response's data, which is where the server's explanation is."""
    return data[-1] if data else None


def _describe(config: ImapConfig, detail: object) -> str:
    """A short, one-line account of ``detail`` that never contains the password."""
    if isinstance(detail, bytes):
        text = detail.decode("utf-8", "replace")
    elif isinstance(detail, BaseException):
        text = str(detail) or type(detail).__name__
    else:
        text = "" if detail is None else str(detail)
    if config.password:
        text = text.replace(config.password, "***")
    text = " ".join(text.split())
    if len(text) > _DETAIL_LIMIT:
        text = text[: _DETAIL_LIMIT - 1] + "…"
    return text or "no details"
