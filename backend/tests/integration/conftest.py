"""A GreenMail server in a container, for the tests marked ``integration``.

One container serves the whole session, on random loopback ports, and is removed when the session
ends. Each test gets the mailbox emptied of messages and of every folder but INBOX. Without a
working Docker the tests are skipped, except in CI, where they fail. ``make test-integration``
runs them.
"""

from __future__ import annotations

import imaplib
import os
import shutil
import smtplib
import ssl
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage

import pytest

from dmarc_dashboard.mail.imap import encode_folder, quote

#: GreenMail's standalone image, pinned so a new release cannot change the tests' server.
IMAGE = "greenmail/standalone:2.1.16"
USER = "reports@example.com"
PASSWORD = "secret"
#: The server's options: every test port, the image's own TLS keystore, and one user who logs in
#: with the address, so a wrong password is refused rather than creating an account.
GREENMAIL_OPTS = " ".join(
    [
        "-Dgreenmail.setup.test.all",
        "-Dgreenmail.hostname=0.0.0.0",
        "-Dgreenmail.tls.keystore.file=/home/greenmail/greenmail.p12",
        "-Dgreenmail.tls.keystore.password=changeit",
        "-Dgreenmail.users=reports:secret@example.com",
        "-Dgreenmail.users.login=email",
    ]
)
#: Seconds any one docker command may take; pulling the image is the slow one.
DOCKER_TIMEOUT = 300
#: Seconds to wait for the server to accept IMAP logins.
STARTUP_TIMEOUT = 60


@dataclass(frozen=True)
class GreenMail:
    """The running server: its host ports, a context that trusts its certificate, the login."""

    imaps_port: int
    imap_port: int
    smtp_port: int
    context: ssl.SSLContext
    user: str = USER
    password: str = PASSWORD


def _docker(*args: str) -> str:
    """Run a docker command; its standard output."""
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=DOCKER_TIMEOUT, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def _docker_works() -> bool:
    """Whether the docker client exists and its daemon answers."""
    if shutil.which("docker") is None:
        return False
    try:
        _docker("info", "--format", "{{.ServerVersion}}")
    except RuntimeError, subprocess.TimeoutExpired:
        return False
    return True


def _host_port(container: str, port: int) -> int:
    """The loopback port Docker published the container's ``port`` on."""
    # One line per address family, such as "127.0.0.1:55001".
    return int(_docker("port", container, f"{port}/tcp").splitlines()[0].rsplit(":", 1)[1])


def _trusting_context(port: int) -> ssl.SSLContext:
    """A context that verifies against the server's own self-signed certificate.

    The certificate names no host, so only the host name check is off; the chain is still
    verified, against this one certificate instead of the system's roots.
    """
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while True:
        try:
            pem = ssl.get_server_certificate(("127.0.0.1", port), timeout=5)
            break
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)
    context = ssl.create_default_context(cadata=pem)
    context.check_hostname = False
    return context


def _wait_for_login(server: GreenMail) -> None:
    """Block until the server accepts the test user's login."""
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while True:
        try:
            conn = imaplib.IMAP4_SSL(
                "127.0.0.1", server.imaps_port, ssl_context=server.context, timeout=5
            )
            conn.login(USER, PASSWORD)
            conn.logout()
            return
        except (OSError, imaplib.IMAP4.error) as exc:
            if time.monotonic() > deadline:
                raise RuntimeError(f"GreenMail did not start: {exc}") from exc
            time.sleep(0.5)


@pytest.fixture(scope="session")
def greenmail() -> Iterator[GreenMail]:
    """A GreenMail container for the session, removed however the session ends."""
    if not _docker_works():
        # CI provides Docker, so there its absence is a failure rather than a quiet skip.
        if os.environ.get("CI"):
            pytest.fail("Docker is not available, so the GreenMail tests cannot run.")
        pytest.skip("Docker is not available, so the GreenMail tests cannot run.")
    container = _docker(
        "run", "-d", "--rm",
        "-e", f"GREENMAIL_OPTS={GREENMAIL_OPTS}",
        "-p", "127.0.0.1:0:3993",
        "-p", "127.0.0.1:0:3143",
        "-p", "127.0.0.1:0:3025",
        IMAGE,
    )  # fmt: skip
    try:
        imaps_port = _host_port(container, 3993)
        server = GreenMail(
            imaps_port=imaps_port,
            imap_port=_host_port(container, 3143),
            smtp_port=_host_port(container, 3025),
            context=_trusting_context(imaps_port),
        )
        _wait_for_login(server)
        yield server
    finally:
        # --rm removes the container once it stops.
        subprocess.run(
            ["docker", "stop", "--time", "2", container],
            capture_output=True,
            timeout=DOCKER_TIMEOUT,
            check=False,
        )


class Mailbox:
    """The test user's mailbox, set up and inspected over a connection of its own.

    Folder names are given decoded and sent encoded, except where a test passes the encoded form
    itself to show the server and the source agree on it.
    """

    def __init__(self, server: GreenMail) -> None:
        """Log in as the test user."""
        self.server = server
        self.conn = imaplib.IMAP4_SSL(
            "127.0.0.1", server.imaps_port, ssl_context=server.context, timeout=10
        )
        self.conn.login(USER, PASSWORD)

    def close(self) -> None:
        """Log out."""
        self.conn.logout()

    def reset(self) -> None:
        """Remove every folder but INBOX, and every message in INBOX."""
        _, lines = self.conn.list()
        for line in lines:
            name = line.rsplit(b' "." ', 1)[1].decode()
            if name != '"INBOX"':
                self._ok(self.conn.delete(name))
        self._ok(self.conn.select("INBOX"))
        self._ok(self.conn.store("1:*", "+FLAGS", r"(\Deleted)"))
        self._ok(self.conn.expunge())
        self.conn.close()

    def create(self, folder: str, *, encoded: bool = False) -> None:
        """Create ``folder``."""
        self._ok(self.conn.create(quote(folder if encoded else encode_folder(folder))))

    def delete(self, folder: str) -> None:
        """Delete ``folder`` and its messages."""
        self._ok(self.conn.delete(quote(encode_folder(folder))))

    def deliver(self, subject: str) -> bytes:
        """Send a message to the test user's INBOX over SMTP; the subject, as bytes."""
        message = EmailMessage()
        message["From"] = "dmarc@example.net"
        message["To"] = USER
        message["Subject"] = subject
        message.set_content("A report would be attached here.")
        with smtplib.SMTP("127.0.0.1", self.server.smtp_port, timeout=10) as smtp:
            smtp.send_message(message)
        return subject.encode()

    def append(self, folder: str, subject: str, received: datetime | None = None) -> bytes:
        """Put a message straight into ``folder``, received at ``received``; the subject."""
        raw = f"From: dmarc@example.net\r\nTo: {USER}\r\nSubject: {subject}\r\n\r\nbody\r\n"
        when = imaplib.Time2Internaldate(received) if received else None
        self._ok(self.conn.append(quote(encode_folder(folder)), None, when, raw.encode()))
        return subject.encode()

    def flags(self, folder: str) -> dict[int, set[str]]:
        """Each message's flags in ``folder``, by UID."""
        self._ok(self.conn.select(quote(encode_folder(folder)), readonly=True))
        _, data = self.conn.uid("FETCH", "1:*", "(FLAGS)")
        self.conn.close()
        result = {}
        for line in data:
            if line is None:
                continue
            text = line.decode()
            uid = int(text.split("UID ", 1)[1].split()[0].rstrip(")"))
            flags = text.split("FLAGS (", 1)[1].split(")", 1)[0].split()
            result[uid] = set(flags)
        return result

    def uidvalidity(self, folder: str) -> int:
        """The UIDVALIDITY of ``folder``."""
        self._ok(self.conn.select(quote(encode_folder(folder)), readonly=True))
        _, values = self.conn.response("UIDVALIDITY")
        self.conn.close()
        return int(values[-1])

    @staticmethod
    def _ok(response: tuple[str, list]) -> None:
        """Fail the test setup on anything but OK."""
        assert response[0] == "OK", response


@pytest.fixture
def mailbox(greenmail: GreenMail) -> Iterator[Mailbox]:
    """The test user's mailbox, emptied before the test."""
    box = Mailbox(greenmail)
    try:
        box.reset()
        yield box
    finally:
        box.close()
