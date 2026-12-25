"""Who reports on each domain and how completely, which subdomains send, and the DKIM keys in use.

A reporter whose reports mostly cover a day or less is taken to report daily; the days between
its first and last report that none of its reports covers are its gaps. A report covers each UTC
day from its begin to the second before its end, since reporters close a day either at
23:59:59 or at the next midnight.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Domain, Record, Report
from ..senders import guess_sender
from .common import (
    Identify,
    Row,
    Scope,
    Thresholds,
    identify_rows,
    latest_policies,
    load_ip_info,
    load_policies,
    load_records,
    rate,
    within,
)

#: The longest typical report a reporter can send and still count as reporting daily.
_DAILY = timedelta(hours=25)


@dataclass(frozen=True)
class ReportOverlap:
    """Two reports from one reporter whose periods overlap."""

    report_id: str
    other_report_id: str
    begin: datetime
    end: datetime
    #: Whether the two cover exactly the same period.
    same_range: bool


@dataclass(frozen=True)
class Gap:
    """Days in a row without a report from a reporter that usually sends one."""

    first: date
    last: date
    days: int


@dataclass(frozen=True)
class ReporterCoverage:
    """One reporter's reports on one domain."""

    org_name: str
    reports: int
    messages: int
    first_begin: datetime
    last_begin: datetime
    last_end: datetime
    #: Whether its reports each cover a day or less.
    daily: bool
    #: Days with a report over the days from its first report to its last.
    regularity: float
    #: Runs of days without a report, latest first, for a daily reporter that reports on most
    #: days (:data:`REGULAR`). Receivers report only days they received mail on, so for others a
    #: day without a report says nothing.
    gaps: list[Gap]
    overlaps: list[ReportOverlap]


@dataclass(frozen=True)
class DomainCoverage:
    """The reporters of one domain, busiest first."""

    domain_id: int
    domain: str
    reporters: list[ReporterCoverage]


@dataclass(frozen=True)
class SubdomainTraffic:
    """Mail with a header-from below the policy domain."""

    domain_id: int
    domain: str
    header_from: str
    messages: int
    aligned_pass: int
    pass_rate: float | None
    #: The effective subdomain and non-existent-subdomain policies the latest report saw.
    sp: str
    np: str


@dataclass(frozen=True)
class DkimSelector:
    """A DKIM selector and signing domain seen on a domain's mail."""

    domain_id: int
    domain: str
    selector: str | None
    signing_domain: str
    first_seen: datetime
    last_seen: datetime
    messages: int
    passed: int
    #: The senders that used it, busiest first.
    senders: list[str]


@dataclass(frozen=True)
class _ReportRow:
    """A report's period and volume, for coverage."""

    domain_id: int
    domain: str
    org_name: str
    report_id: str
    begin: datetime
    end: datetime
    messages: int


#: The share of days a reporter must report on for a day without one to count as a gap.
REGULAR = 0.8
#: Gaps listed per reporter.
MAX_GAPS = 20


def _covered_days(begin: datetime, end: datetime) -> list[date]:
    """The UTC days a report covers."""
    last = max(end - timedelta(seconds=1), begin).date()
    day = begin.date()
    days = []
    while day <= last:
        days.append(day)
        day += timedelta(days=1)
    return days


def reporter_coverage_of(
    org_name: str, reports: list[_ReportRow], thresholds: Thresholds
) -> ReporterCoverage:
    """One reporter's coverage from its reports on one domain."""
    reports = sorted(reports, key=lambda item: (item.begin, item.end, item.report_id))
    daily = (
        len(reports) >= thresholds.daily_min_reports
        and statistics.median(item.end - item.begin for item in reports) <= _DAILY
    )
    covered = {day for item in reports for day in _covered_days(item.begin, item.end)}
    span = (max(covered) - min(covered)).days + 1
    regularity = len(covered) / span
    gaps: list[Gap] = []
    if daily and regularity >= REGULAR:
        run: list[date] = []
        day = min(covered)
        while day <= max(covered):
            if day not in covered:
                run.append(day)
            elif run:
                gaps.append(Gap(run[0], run[-1], len(run)))
                run = []
            day += timedelta(days=1)
        gaps.reverse()
    overlaps = []
    reach = reports[0]
    for item in reports[1:]:
        if item.begin < reach.end:
            overlaps.append(
                ReportOverlap(
                    report_id=reach.report_id,
                    other_report_id=item.report_id,
                    begin=item.begin,
                    end=min(item.end, reach.end),
                    same_range=(item.begin, item.end) == (reach.begin, reach.end),
                )
            )
        if item.end > reach.end:
            reach = item
    return ReporterCoverage(
        org_name=org_name,
        reports=len(reports),
        messages=sum(item.messages for item in reports),
        first_begin=reports[0].begin,
        last_begin=reports[-1].begin,
        last_end=max(item.end for item in reports),
        daily=daily,
        regularity=round(regularity, 3),
        gaps=gaps[:MAX_GAPS],
        overlaps=overlaps,
    )


async def reporter_coverage(
    db: AsyncSession, scope: Scope | None = None, thresholds: Thresholds | None = None
) -> list[DomainCoverage]:
    """Every domain's reporters in ``scope``, by domain name."""
    scope = scope or Scope()
    messages = (
        select(Record.report_id, func.sum(Record.count).label("messages"))
        .group_by(Record.report_id)
        .subquery()
    )
    query = (
        select(
            Report.domain_id,
            Domain.name,
            Report.org_name,
            Report.report_id,
            Report.begin,
            Report.end,
            func.coalesce(messages.c.messages, 0),
        )
        .join(Domain, Report.domain_id == Domain.id)
        .outerjoin(messages, messages.c.report_id == Report.id)
        .where(*scope.conditions())
    )
    grouped: dict[tuple[int, str], dict[str, list[_ReportRow]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for row in (await db.execute(query)).all():
        report = _ReportRow(*row)
        grouped[(report.domain_id, report.domain)][report.org_name].append(report)
    result = []
    for (domain_id, name), reporters in sorted(grouped.items(), key=lambda item: item[0][1]):
        coverages = [
            reporter_coverage_of(org, reports, thresholds or Thresholds())
            for org, reports in reporters.items()
        ]
        coverages.sort(key=lambda item: (-item.messages, -item.reports, item.org_name))
        result.append(DomainCoverage(domain_id, name, coverages))
    return result


async def subdomain_traffic(db: AsyncSession, scope: Scope | None = None) -> list[SubdomainTraffic]:
    """Mail from subdomains of each policy domain, busiest first, with the policy that applied."""
    scope = scope or Scope()
    rows = await load_records(db, scope)
    policies = latest_policies(await load_policies(db, scope))
    messages: Counter[tuple[int, str]] = Counter()
    passed: Counter[tuple[int, str]] = Counter()
    names: dict[int, str] = {}
    for row in rows:
        header = row.header_from
        if not header or header == row.domain or not within(header, row.domain):
            continue
        names[row.domain_id] = row.domain
        messages[(row.domain_id, header)] += row.count
        if row.aligned:
            passed[(row.domain_id, header)] += row.count
    result = []
    for (domain_id, header), count in messages.items():
        policy = policies[domain_id].policy
        result.append(
            SubdomainTraffic(
                domain_id=domain_id,
                domain=names[domain_id],
                header_from=header,
                messages=count,
                aligned_pass=passed[(domain_id, header)],
                pass_rate=rate(passed[(domain_id, header)], count),
                sp=policy.sp,
                np=policy.np,
            )
        )
    return sorted(result, key=lambda item: (-item.messages, item.domain, item.header_from))


async def dkim_selectors(
    db: AsyncSession, scope: Scope | None = None, *, identify: Identify = guess_sender
) -> list[DkimSelector]:
    """Every DKIM selector and signing domain on each domain's mail, busiest first."""
    rows = await load_records(db, scope or Scope())
    ip_info = await load_ip_info(db, (row.source_ip for row in rows))
    guesses = identify_rows(rows, ip_info, identify)
    found: dict[tuple[int, str | None, str], list[Row]] = defaultdict(list)
    passed: Counter[tuple[int, str | None, str]] = Counter()
    for row in rows:
        # A record counts once per signature however often the receiver listed it.
        verified: dict[tuple[int, str | None, str], bool] = {}
        for check in row.checks:
            if check.kind == "dkim" and check.domain:
                key = (row.domain_id, check.selector, check.domain)
                verified[key] = verified.get(key, False) or check.result == "pass"
        for key, ok in verified.items():
            found[key].append(row)
            if ok:
                passed[key] += row.count
    result = []
    for key, key_rows in found.items():
        senders: Counter[str] = Counter()
        for row in key_rows:
            senders[guesses[row.id].name] += row.count
        result.append(
            DkimSelector(
                domain_id=key[0],
                domain=key_rows[0].domain,
                selector=key[1],
                signing_domain=key[2],
                first_seen=min(row.begin for row in key_rows),
                last_seen=max(row.end for row in key_rows),
                messages=sum(row.count for row in key_rows),
                passed=passed[key],
                senders=[
                    name
                    for name, _ in sorted(senders.items(), key=lambda item: (-item[1], item[0]))
                ],
            )
        )
    return sorted(
        result,
        key=lambda item: (item.domain, -item.messages, item.signing_domain, item.selector or ""),
    )
