"""From report files to stored reports: parse each one and keep it in a transaction of its own.

Shared by the fetcher, which takes the files out of mail, and the ``import`` and ``reparse``
commands, which read them from disk. One report per transaction keeps the database's write lock
short, so the web application is never kept waiting behind a large import.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from jigkit.db import session_scope
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .parse import parse_report
from .store import Stored, store_report
from .types import ReportError, ReportFile

logger = logging.getLogger(__name__)


@dataclass
class Tally:
    """What a batch of files came to."""

    new: int = 0
    duplicate: int = 0
    #: The files that were not reports, with the reason for each.
    failed: list[tuple[str, str]] = field(default_factory=list)
    #: The domains new reports arrived for.
    domains: set[str] = field(default_factory=set)
    #: The rows of the new reports.
    report_ids: list[int] = field(default_factory=list)

    def add(self, stored: Stored) -> None:
        """Count one stored report."""
        if stored.status == "new":
            self.new += 1
            self.domains.add(stored.domain)
            self.report_ids.append(stored.report_id)
        else:
            self.duplicate += 1

    def fail(self, name: str, reason: str) -> None:
        """Count one file that could not be read as a report."""
        self.failed.append((name, reason))


async def ingest(
    sessionmaker: async_sessionmaker[AsyncSession],
    data_dir: Path,
    file: ReportFile,
    source: str,
) -> Stored:
    """Parse and keep one report; raises :class:`ReportError` when it is not one.

    Anything the parser raises counts as the report being unreadable, since its content comes
    from strangers; only storing it, in the database and the archive, can fail otherwise.
    """
    try:
        report = parse_report(file.xml)
    except ReportError:
        raise
    except Exception as error:
        raise ReportError(f"could not be parsed: {type(error).__name__}: {error}") from error
    async with session_scope(sessionmaker, write=True) as db:
        return await store_report(db, data_dir, file, report, source)


async def ingest_all(
    sessionmaker: async_sessionmaker[AsyncSession],
    data_dir: Path,
    files: Iterable[ReportFile],
    source: str,
    tally: Tally | None = None,
) -> Tally:
    """Keep every report among ``files``, counting the rest as failures rather than stopping.

    ``source`` is recorded with each report; for files it is followed by the file's name.
    """
    tally = tally or Tally()
    for file in files:
        try:
            stored = await ingest(sessionmaker, data_dir, file, f"{source}{file.filename}")
        except ReportError as problem:
            logger.warning(
                "%s is not a report this application can read: %s", file.filename, problem
            )
            tally.fail(file.filename, str(problem))
            continue
        tally.add(stored)
    return tally
