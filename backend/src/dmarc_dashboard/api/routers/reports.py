"""The reports themselves: a list, one report's records, and its file as it arrived."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import case, func, select
from sqlalchemy.orm import selectinload

from ...ingest.extract import open_report
from ...ingest.store import ARCHIVE
from ...ingest.types import ReportError
from ...models import Domain, Record, Report
from ..deps import DbDep, ServicesDep, get_user

router = APIRouter(prefix="/reports", tags=["reports"], dependencies=[Depends(get_user)])

#: Records whose evaluated DKIM or SPF passed: what DMARC enforced on the messages.
_ALIGNED = (Record.dkim == "pass") | (Record.spf == "pass")


class ReportSummary(BaseModel):
    id: int
    domain: str
    org_name: str
    report_id: str
    begin: datetime
    end: datetime
    records: int
    messages: int
    aligned_pass: int
    p: str | None
    source: str
    imported_at: datetime


class ReportPage(BaseModel):
    total: int
    page: int
    per_page: int
    reports: list[ReportSummary]
    #: The reporters, for a filter.
    reporters: list[str]


class AuthResultOut(BaseModel):
    kind: str
    domain: str | None
    result: str
    selector: str | None
    scope: str | None
    human_result: str | None


class RecordOut(BaseModel):
    source_ip: str
    count: int
    disposition: str
    dkim: str | None
    spf: str | None
    header_from: str | None
    envelope_from: str | None
    envelope_to: str | None
    reasons: list[dict[str, Any]]
    auth_results: list[AuthResultOut]


class ReportOut(ReportSummary):
    org_email: str | None
    extra_contact_info: str | None
    version: str | None
    errors: list[str]
    sp: str | None
    np: str | None
    pct: int | None
    adkim: str | None
    aspf: str | None
    fo: str | None
    testing: str | None
    discovery_method: str | None
    file_name: str
    record_rows: list[RecordOut]


def _summary_columns():
    """The aggregate columns a report summary adds to the report's own."""
    return (
        func.count(Record.id).label("records"),
        func.coalesce(func.sum(Record.count), 0).label("messages"),
        func.coalesce(func.sum(case((_ALIGNED, Record.count), else_=0)), 0).label("aligned"),
    )


@router.get("")
async def list_reports(
    db: DbDep,
    domain: str | None = None,
    reporter: str | None = None,
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
) -> ReportPage:
    """Reports, the most recent first, by domain and reporter when given."""
    filters = []
    if domain:
        filters.append(Domain.name == domain.lower())
    if reporter:
        filters.append(Report.org_name == reporter)
    total = (
        await db.execute(select(func.count(Report.id)).join(Domain).where(*filters))
    ).scalar_one()
    rows = await db.execute(
        select(Report, Domain.name, *_summary_columns())
        .join(Domain, Domain.id == Report.domain_id)
        .outerjoin(Record, Record.report_id == Report.id)
        .where(*filters)
        .group_by(Report.id, Domain.name)
        .order_by(Report.begin.desc(), Report.id.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    reporters = (
        await db.execute(select(Report.org_name).distinct().order_by(Report.org_name))
    ).scalars()
    return ReportPage(
        total=total,
        page=page,
        per_page=per_page,
        reports=[
            _summary(report, name, records, messages, aligned)
            for report, name, records, messages, aligned in rows.all()
        ],
        reporters=list(reporters),
    )


def _summary(report: Report, domain: str, records: int, messages: int, aligned: int):
    """A report's line in the list."""
    return ReportSummary(
        id=report.id,
        domain=domain,
        org_name=report.org_name,
        report_id=report.report_id,
        begin=report.begin,
        end=report.end,
        records=records,
        messages=messages,
        aligned_pass=aligned,
        p=report.p,
        source=report.source,
        imported_at=report.imported_at,
    )


async def _report(db: DbDep, report_id: int) -> Report:
    """The report with its records, or 404."""
    report = (
        await db.execute(
            select(Report).where(Report.id == report_id).options(selectinload(Report.records))
        )
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not_found")
    return report


@router.get("/{report_id}")
async def read_report(report_id: int, db: DbDep) -> ReportOut:
    """One report: its metadata, the policy the receiver saw, and every record."""
    report = await _report(db, report_id)
    records = sorted(report.records, key=lambda r: (-r.count, r.source_ip))
    messages = sum(r.count for r in records)
    aligned = sum(r.count for r in records if "pass" in (r.dkim, r.spf))
    summary = _summary(report, report.domain.name, len(records), messages, aligned)
    return ReportOut(
        **summary.model_dump(),
        org_email=report.org_email,
        extra_contact_info=report.extra_contact_info,
        version=report.version,
        errors=report.errors,
        sp=report.sp,
        np=report.np,
        pct=report.pct,
        adkim=report.adkim,
        aspf=report.aspf,
        fo=report.fo,
        testing=report.testing,
        discovery_method=report.discovery_method,
        file_name=report.file_path.rsplit("/", 1)[-1],
        record_rows=[
            RecordOut(
                source_ip=r.source_ip,
                count=r.count,
                disposition=r.disposition,
                dkim=r.dkim,
                spf=r.spf,
                header_from=r.header_from,
                envelope_from=r.envelope_from,
                envelope_to=r.envelope_to,
                reasons=r.reasons,
                auth_results=[
                    AuthResultOut(
                        kind=a.kind,
                        domain=a.domain,
                        result=a.result,
                        selector=a.selector,
                        scope=a.scope,
                        human_result=a.human_result,
                    )
                    for a in r.auth_results
                ],
            )
            for r in records
        ],
    )


def _read_file(services: ServicesDep, report: Report) -> bytes:
    """The archived file's bytes; 404 when it has gone from the archive.

    A path that leads outside the archive (``reports/`` in the data directory), by ``..``, an
    absolute path or a symbolic link, is treated as missing, so a bad row can never serve the
    database, the key or another file on the host.
    """
    data_dir = services.settings.data_dir.resolve()
    path = (data_dir / report.file_path).resolve()
    if not path.is_relative_to(data_dir / ARCHIVE):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "file_missing")
    try:
        return path.read_bytes()
    except FileNotFoundError, IsADirectoryError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "file_missing") from None


async def _file(services: ServicesDep, report: Report) -> bytes:
    """:func:`_read_file` in a worker thread, so a large file does not hold up other requests."""
    return await asyncio.to_thread(_read_file, services, report)


def content_disposition(name: str) -> str:
    """An attachment header for ``name`` (RFC 6266).

    ``filename*`` carries the name percent-encoded as UTF-8; ``filename`` carries an ASCII
    stand-in, with anything that could end or break the quoted string replaced, for clients
    that do not read ``filename*``.
    """
    fallback = re.sub(r'[^\x20-\x7e]|["\\%]', "_", name) or "report"
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(name, safe='')}"


@router.get("/{report_id}/file", response_class=Response)
async def download_report(report_id: int, db: DbDep, services: ServicesDep) -> Response:
    """The report's file exactly as it arrived."""
    report = await _report(db, report_id)
    name = report.file_path.rsplit("/", 1)[-1]
    return Response(
        await _file(services, report),
        media_type="application/octet-stream",
        headers={"Content-Disposition": content_disposition(name)},
    )


@router.get("/{report_id}/xml", response_class=Response)
async def report_xml(report_id: int, db: DbDep, services: ServicesDep) -> Response:
    """The report's XML, decompressed in a worker thread, for reading in the browser."""
    report = await _report(db, report_id)
    data = await _file(services, report)
    try:
        xml = (await asyncio.to_thread(open_report, report.file_path, data)).xml
    except ReportError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unreadable") from None
    return Response(xml, media_type="text/plain; charset=utf-8")
