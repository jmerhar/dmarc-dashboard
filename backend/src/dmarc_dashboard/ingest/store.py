"""Keeping a parsed report: its file in the archive, its rows in the database.

The archive is ``reports/<domain>/<year>/`` under the data directory, one file per report exactly
as it arrived, so the database can always be rebuilt from it (``reparse``). A report is the same
report when its bytes are (sha256) or when its reporter and report id are, whichever matches
first; a second copy is a duplicate and changes nothing.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuthResult, Domain, Record, Report
from .types import Record as ParsedRecord
from .types import Report as ParsedReport
from .types import ReportFile

#: The archive's directory under the data directory.
ARCHIVE = "reports"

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


def archive_name(report: ParsedReport, data: bytes) -> str:
    """The conventional ``<org>!<domain>!<begin>!<end>`` name, safe on any file system."""
    org = _UNSAFE.sub("_", report.org_name).strip("._") or "unknown"
    domain = _UNSAFE.sub("_", report.policy.domain).strip("._") or "unknown"
    begin = int(report.begin.timestamp())
    end = int(report.end.timestamp())
    return f"{org}!{domain}!{begin}!{end}{extension(data)}"


def _write_new(directory: Path, name: str, data: bytes, digest: str) -> Path:
    """Write ``data`` under ``name`` in ``directory`` without replacing another report's file.

    Two different reports can share a name (one reporter, one domain, one period, two report
    ids); the second gets the start of its digest added. The file is written to a temporary name
    and linked into place, so a crash never leaves half a report under a real name.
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
                    return target
                continue
            return target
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
    """
    digest = sha256(file.data)
    existing = await _existing(db, report, digest)
    if existing is not None:
        return Stored("duplicate", report.policy.domain, existing)

    year = f"{report.begin.year:04d}"
    directory = data_dir / ARCHIVE / (_UNSAFE.sub("_", report.policy.domain) or "unknown") / year
    path = _write_new(directory, archive_name(report, file.data), file.data, digest)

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
                file_path=str(path.relative_to(data_dir)),
                sha256=digest,
                source=source,
                records=[_record(record) for record in report.records],
            )
            db.add(row)
            await db.flush()
    except IntegrityError:
        existing = await _existing(db, report, digest)
        if existing is None:
            raise
        _forget(path, file.data)
        return Stored("duplicate", policy.domain, existing)
    return Stored("new", policy.domain, row.id)


def _forget(path: Path, data: bytes) -> None:
    """Remove a file this process archived for a report another process stored first.

    Only when it still holds these bytes: the winner may have written the same name.
    """
    if path.exists() and path.read_bytes() == data:
        path.unlink()


def _record(record: ParsedRecord) -> Record:
    """The row for one parsed record and its authentication results."""
    return Record(
        source_ip=record.source_ip,
        count=record.count,
        disposition=record.disposition,
        dkim=record.dkim,
        spf=record.spf,
        header_from=record.header_from,
        envelope_from=record.envelope_from,
        envelope_to=record.envelope_to,
        reasons=[{"type": r.type, "comment": r.comment} for r in record.reasons],
        auth_results=[
            AuthResult(
                kind=a.kind,
                domain=a.domain,
                result=a.result,
                selector=a.selector,
                scope=a.scope,
                human_result=a.human_result,
            )
            for a in record.auth_results
        ],
    )
