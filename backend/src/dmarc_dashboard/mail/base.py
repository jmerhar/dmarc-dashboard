"""What the fetcher needs from a mailbox, whatever kind it is.

A source is opened as a context manager and yields messages it has not handed out before, by the
cursor the caller keeps for each folder. Everything here is synchronous; the fetcher runs it in a
worker thread.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from typing import Protocol


class MailError(RuntimeError):
    """The mailbox could not be read: unreachable, a protocol error, a missing folder."""


class MailAuthError(MailError):
    """The mailbox refused the credentials."""


class AfterFetch(StrEnum):
    """What happens to a message once its reports are stored."""

    LEAVE = "leave"
    MARK_READ = "read"
    MOVE = "move"


@dataclass(frozen=True)
class Cursor:
    """How far a folder has been read: its UIDVALIDITY and the highest UID handed out."""

    uidvalidity: int
    last_uid: int


@dataclass(frozen=True)
class MessageKey:
    """Where a message is, stable for as long as the folder's UIDVALIDITY is."""

    folder: str
    uidvalidity: int
    uid: int


@dataclass(frozen=True)
class MailMessage:
    """A whole message, as RFC 5322 bytes."""

    key: MessageKey
    raw: bytes


@dataclass(frozen=True)
class FolderCount:
    """What a connection test found in one folder."""

    folder: str
    exists: bool
    #: Messages the fetcher would consider: those with attachments, since the start date.
    candidates: int


class MailSession(Protocol):
    """An open connection to a mailbox."""

    def new_messages(
        self, folder: str, cursor: Cursor | None, since: date | None
    ) -> Iterator[MailMessage]:
        """The messages in ``folder`` past ``cursor``, oldest first.

        With no cursor, or one whose UIDVALIDITY no longer matches the folder's, the folder is
        read from the start, limited to messages received on or after ``since`` when given.
        """
        ...

    def after_fetch(self, key: MessageKey, action: AfterFetch, target: str | None) -> None:
        """Mark the message read or move it to ``target``; ``LEAVE`` does nothing."""
        ...

    def count(self, folders: list[str], since: date | None) -> list[FolderCount]:
        """What each folder holds, for a connection test."""
        ...


class MailSource(Protocol):
    """A configured mailbox, opened for one round of fetching."""

    def open(self) -> AbstractContextManager[MailSession]:
        """Connect and log in; raises :class:`MailAuthError` or :class:`MailError`."""
        ...
