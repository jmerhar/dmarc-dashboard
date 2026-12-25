"""Keeping a parsed report: its file in the archive, its rows in the database.

The archive is ``reports/<domain>/<year>/`` under the data directory, one file per report exactly
as it arrived, so the database can always be rebuilt from it (``reparse``). A report is the same
report when its bytes are (sha256) or when its reporter and report id are, whichever matches
first; a second copy is a duplicate and changes nothing.

A report's records and their authentication results are inserted in batches of plain rows rather
than as a graph of ORM objects, so even the largest report the parser accepts is stored in a
fraction of a second and the database's write lock is held only that long.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import func, insert, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuthResult, Domain, Record, Report
from .types import AuthResult as ParsedAuthResult
from .types import Record as ParsedRecord
from .types import Report as ParsedReport
from .types import ReportError, ReportFile

#: The archive's directory under the data directory.
ARCHIVE = "reports"
#: Rows sent to the database per INSERT statement.
INSERT_BATCH = 1000

#: The longest the reporter's name and the domain may each be in an archived file's name, and
#: the domain in its directory's. With the two timestamps, the separators, the digest
#: :func:`_write_new` may add and the extension, a file name stays under 200 bytes, well within
#: the 255 that file systems allow.
MAX_NAME_PART = 64
MAX_DIRECTORY_NAME = 200
#: The hex digits of a name's own digest added to a part that had to be shortened, so two long
#: names that start alike still differ.
_NAME_DIGEST = 10
#: Why writing to the archive can fail for every report alike: the disk, its permissions or the
#: process's limits, rather than anything about one report. These stop the round, so the message
#: is read again once the problem is fixed; other failures are the report's alone.
_ENVIRONMENT_ERRORS = frozenset(
    {
        errno.ENOSPC,
        errno.EDQUOT,
        errno.EROFS,
        errno.EACCES,
        errno.EPERM,
        errno.EIO,
        errno.EMFILE,
        errno.ENFILE,
        errno.ENOMEM,
    }
)

_UNSAFE = re.compile(r"[^A-Za-z0-9._@+-]+")


@dataclass(frozen=True)
class Stored:
    """What became of one report."""

    status: Literal["new", "duplicate"]
    domain: str
    #: The report's row; for a duplicate, the row it duplicates.
    report_id: int


def sha256(data: bytes) -> str:
    """The hex digest reports are told apart by."""
    return hashlib.sha256(data).hexdigest()


def extension(data: bytes) -> str:
    """The extension the archived file gets, from what its bytes are rather than its old name."""
    if data.startswith(b"PK\x03\x04"):
        return ".zip"
    if data.startswith(b"\x1f\x8b"):
        return ".xml.gz"
    return ".xml"


def safe_name(text: str, limit: int) -> str:
    """``text`` as one component of a file name, in ASCII and at most ``limit`` bytes.

    Characters outside a safe set become ``_`` and leading and trailing dots and underscores
    are dropped, so the result is never hidden, ``.`` or ``..``; nothing left is ``unknown``.
    A longer result keeps its start, which a person recognises, and ends in ``~`` and the start
    of ``text``'s digest, so names that only differ past the cut stay apart.
    """
    name = _UNSAFE.sub("_", text).strip("._") or "unknown"
    if len(name) <= limit:
        return name
    digest = hashlib.sha256(text.encode()).hexdigest()[:_NAME_DIGEST]
    return f"{name[: limit - _NAME_DIGEST - 1]}~{digest}"


def archive_name(report: ParsedReport, data: bytes) -> str:
    """The conventional ``<org>!<domain>!<begin>!<end>`` name, safe on any file system.

    The reporter's name and the domain are each cut to :data:`MAX_NAME_PART` bytes.
    """
    org = safe_name(report.org_name, MAX_NAME_PART)
    domain = safe_name(report.policy.domain, MAX_NAME_PART)
    begin = int(report.begin.timestamp())
    end = int(report.end.timestamp())
    return f"{org}!{domain}!{begin}!{end}{extension(data)}"


def archive_directory(data_dir: Path, report: ParsedReport) -> Path:
    """Where ``report``'s file goes: ``reports/<domain>/<year>/`` under ``data_dir``."""
    domain = safe_name(report.policy.domain, MAX_DIRECTORY_NAME)
    return data_dir / ARCHIVE / domain / f"{report.begin.year:04d}"


def _archive(
    data_dir: Path, file: ReportFile, report: ParsedReport, digest: str
) -> tuple[Path, bool]:
    """Write ``file`` into the archive, as :func:`_write_new` does.

    :raises ReportError: when this report's file cannot be written for a reason of its own,
        such as a name the file system refuses.
    :raises OSError: when the archive cannot be written at all (:data:`_ENVIRONMENT_ERRORS`).
    """
    try:
        return _write_new(
            archive_directory(data_dir, report), archive_name(report, file.data), file.data, digest
        )
    except OSError as error:
        if error.errno in _ENVIRONMENT_ERRORS:
            raise
        raise ReportError(f"could not be archived: {error.strerror or error}") from error


def _write_new(directory: Path, name: str, data: bytes, digest: str) -> tuple[Path, bool]:
    """Write ``data`` under ``name`` in ``directory`` without replacing another report's file.

    Two different reports can share a name (one reporter, one domain, one period, two report
    ids); the second gets the start of its digest added. The file is written to a temporary name
    and linked into place, so a crash never leaves half a report under a real name.

    :returns: the file's path, and whether this call created it: False when a file holding the
        same bytes was already in place, which then belongs to whoever wrote it.
    """
    directory.mkdir(parents=True, exist_ok=True)
    suffix = extension(data)
    stem = name.removesuffix(suffix)
    candidates = (name, f"{stem}!{digest[:12]}{suffix}")
    fd, temporary = tempfile.mkstemp(dir=directory, prefix=".incoming-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        for candidate in candidates:
            target = directory / candidate
            try:
                os.link(temporary, target)
            except FileExistsError:
                if target.read_bytes() == data:
                    return target, False
                continue
            return target, True
        raise FileExistsError(f"{directory / candidates[-1]} holds a different report")
    finally:
        os.unlink(temporary)


async def _domain(db: AsyncSession, name: str) -> Domain:
    """The domain's row, made the first time a report about it arrives."""
    domain = (await db.execute(select(Domain).where(Domain.name == name))).scalar_one_or_none()
    if domain is None:
        domain = Domain(name=name)
        db.add(domain)
        await db.flush()
    return domain


async def _existing(db: AsyncSession, report: ParsedReport, digest: str) -> int | None:
    """The row of a report already kept with these bytes, or this reporter's report id."""
    query = select(Report.id).where(
        or_(
            Report.sha256 == digest,
            (Report.org_name == report.org_name) & (Report.report_id == report.report_id),
        )
    )
    return (await db.execute(query.limit(1))).scalar_one_or_none()


async def store_report(
    db: AsyncSession, data_dir: Path, file: ReportFile, report: ParsedReport, source: str
) -> Stored:
    """Archive ``file`` and add ``report``'s rows, unless the report is already kept.

    Runs in the caller's transaction, which should be a writing one (``session_scope(...,
    write=True)``), and flushes but does not commit. If another process stores the same report
    between the check and the insert anyway, the unique constraints refuse the second and this
    returns a duplicate.

    :raises ReportError: when the report's file cannot be archived for a reason of its own.
    :raises OSError: when the archive cannot be written at all, and the database's errors: both
        say nothing about the report, so the caller should stop rather than pass it over.
    """
    digest = sha256(file.data)
    existing = await _existing(db, report, digest)
    if existing is not None:
        return Stored("duplicate", report.policy.domain, existing)

    path, created = _archive(data_dir, file, report, digest)
    relative = str(path.relative_to(data_dir))

    policy = report.policy
    try:
        async with db.begin_nested():
            domain = await _domain(db, policy.domain)
            row = Report(
                domain_id=domain.id,
                org_name=report.org_name,
                org_email=report.org_email,
                extra_contact_info=report.extra_contact_info,
                report_id=report.report_id,
                version=report.version,
                begin=report.begin,
                end=report.end,
                errors=list(report.errors),
                adkim=policy.adkim,
                aspf=policy.aspf,
                p=policy.p,
                sp=policy.sp,
                np=policy.np,
                pct=policy.pct,
                fo=policy.fo,
                testing=policy.testing,
                discovery_method=policy.discovery_method,
                file_path=relative,
                sha256=digest,
                source=source,
            )
            db.add(row)
            await db.flush()
            await _insert_records(db, row.id, report.records)
    except IntegrityError:
        existing = await _existing(db, report, digest)
        if existing is None:
            raise
        if created and not await _referenced(db, relative):
            path.unlink(missing_ok=True)
        return Stored("duplicate", policy.domain, existing)
    return Stored("new", policy.domain, row.id)


async def _referenced(db: AsyncSession, file_path: str) -> bool:
    """Whether a stored report's row names the archived file ``file_path``.

    A file this process created for a report another process stored first is removed unless
    that other process's row adopted it, which it does when it found the same bytes in place.
    """
    query = select(Report.id).where(Report.file_path == file_path).limit(1)
    return (await db.execute(query)).scalar_one_or_none() is not None


async def _insert_records(
    db: AsyncSession, report_id: int, records: Sequence[ParsedRecord]
) -> None:
    """Insert ``records`` and their authentication results for the report ``report_id``.

    Batches of :data:`INSERT_BATCH` rows go in one statement each. The records' ids are given
    rather than returned, since SQLite only returns the ids of a many-row insert in order one row
    at a time: they continue from the highest id in the table, which no other writer can take
    meanwhile because the report's row, already flushed, holds the database's write lock until
    the transaction ends.
    """
    highest = (await db.execute(select(func.max(Record.id)))).scalar_one() or 0
    record_rows = []
    auth_rows = []
    for record_id, record in enumerate(records, start=highest + 1):
        record_rows.append(_record_row(record_id, report_id, record))
        auth_rows.extend(_auth_row(record_id, auth) for auth in record.auth_results)
    for table, rows in ((Record.__table__, record_rows), (AuthResult.__table__, auth_rows)):
        for start in range(0, len(rows), INSERT_BATCH):
            await db.execute(insert(table), rows[start : start + INSERT_BATCH])


def _record_row(record_id: int, report_id: int, record: ParsedRecord) -> dict[str, Any]:
    """The column values of one parsed record's row."""
    return {
        "id": record_id,
        "report_id": report_id,
        "source_ip": record.source_ip,
        "count": record.count,
        "disposition": record.disposition,
        "dkim": record.dkim,
        "spf": record.spf,
        "header_from": record.header_from,
        "envelope_from": record.envelope_from,
        "envelope_to": record.envelope_to,
        "reasons": [{"type": r.type, "comment": r.comment} for r in record.reasons],
    }


def _auth_row(record_id: int, auth: ParsedAuthResult) -> dict[str, Any]:
    """The column values of one authentication result's row."""
    return {
        "record_id": record_id,
        "kind": auth.kind,
        "domain": auth.domain,
        "result": auth.result,
        "selector": auth.selector,
        "scope": auth.scope,
        "human_result": auth.human_result,
    }
