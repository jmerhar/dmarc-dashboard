"""The dashboard's views: every domain at a glance, and one domain in depth.

The figures come straight from :mod:`dmarc_dashboard.analysis`, over a period of whole days
ending now (``days``, 30 by default). The daily series run to today: reports arrive a day or two
after the day they cover, so the last days usually read as zero, and ``last_report_day`` tells
how far the reports have come.

Ignored domains are left out of the overview's cards and totals and listed by name instead.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from jigkit.models import utcnow
from pydantic import BaseModel
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ...analysis import Scope, Thresholds
from ...analysis.core import (
    CoreReport,
    CountryTotal,
    FailingSubnet,
    all_country_totals,
    all_failing_subnets,
    core_report,
)
from ...analysis.coverage import (
    DkimSelector,
    DomainCoverage,
    SubdomainTraffic,
    dkim_selectors,
    reporter_coverage,
    subdomain_traffic,
)
from ...analysis.forwarding import ForwardingReport, forwarding_report
from ...analysis.inventory import SenderSummary, sender_inventory
from ...analysis.mismatch import PolicyMismatch, policy_mismatches
from ...analysis.readiness import DomainReadiness, enforcement_readiness
from ...analysis.trends import DayPoint, daily_series
from ...appconfig import read_config
from ...dnsstate import followed_domains, latest_dns_checks, published_policy
from ...models import Alert, Domain, FetchRequest, Report
from ...thresholds import resolve
from ..deps import DbDep, get_user
from .alerts import AlertOut, alert_out

router = APIRouter(tags=["dashboard"], dependencies=[Depends(get_user)])

Days = Annotated[int, Query(ge=1, le=3660, description="Whole days back from now")]


@dataclass(frozen=True)
class DomainCard:
    """One domain on the overview."""

    name: str
    messages: int
    aligned_pass: int
    fail: int
    #: Aligned passes over messages; None without mail in the period.
    pass_rate: float | None
    #: The latest policy reporters saw: ``p``, ``pct`` and whether it enforces.
    policy: str | None
    pct: int | None
    policy_status: str | None
    #: ``ready``, ``almost``, ``not_yet``, or ``no_reports`` when the period has none to judge.
    readiness: str | None
    open_alerts: int
    last_report_end: datetime | None
    #: The UTC day the latest report begins on, whenever it arrived; the series count a report on
    #: that day, so the days after it have not been reported yet.
    last_report_day: date | None
    #: Every day of the period, up to and including today.
    days: list[DayPoint]


@dataclass(frozen=True)
class AlertCounts:
    actionable: int
    suspicious: int
    operational: int


@dataclass(frozen=True)
class OverviewOut:
    since: datetime
    until: datetime
    domains: list[DomainCard]
    #: The domains a person chose to ignore, by name; their figures are not in the totals.
    ignored_domains: list[str]
    alerts: AlertCounts
    reports: int
    messages: int
    aligned_pass: int


@dataclass(frozen=True)
class DnsState:
    checked_at: datetime
    result: dict[str, Any]
    changes: list[dict[str, Any]]


@dataclass(frozen=True)
class DomainOut:
    """Everything known about one domain over the period."""

    name: str
    ignored: bool
    since: datetime
    until: datetime
    last_report_day: date | None
    core: CoreReport
    #: Every day of the period, up to and including today.
    days: list[DayPoint]
    senders: list[SenderSummary]
    forwarding: ForwardingReport
    readiness: DomainReadiness | None
    coverage: DomainCoverage | None
    subdomains: list[SubdomainTraffic]
    selectors: list[DkimSelector]
    failing_subnets: list[FailingSubnet]
    countries: list[CountryTotal]
    dns: DnsState | None
    mismatch: PolicyMismatch | None
    alerts: list[AlertOut]


async def _thresholds(db: AsyncSession) -> Thresholds:
    """The analysis thresholds with the settings' overrides."""
    return Thresholds.from_overrides(resolve((await read_config(db)).alert_thresholds))


def _period(days: int) -> tuple[datetime, datetime]:
    """From the start of the day ``days`` ago to now."""
    now = utcnow()
    start = (now - timedelta(days=days)).replace(hour=0, minute=0, second=0, microsecond=0)
    return start, now


class DomainIn(BaseModel):
    #: True to stop following the domain: no DNS checks, no alerts, no card on the overview.
    ignored: bool


class DomainSettingsOut(BaseModel):
    name: str
    ignored: bool


def _no_mail(since: datetime, until: datetime) -> list[DayPoint]:
    """A series of empty days over the period, for a domain without mail in it."""
    first, last = since.astimezone(UTC).date(), until.astimezone(UTC).date()
    return [
        DayPoint(first + timedelta(days=offset), 0, 0, 0, 0, 0)
        for offset in range((last - first).days + 1)
    ]


async def _last_report_days(db: AsyncSession) -> dict[str, date]:
    """The UTC day each domain's latest report begins on, by name: the day the series count it."""
    rows = await db.execute(
        select(Domain.name, func.max(Report.begin)).join(Report).group_by(Domain.name)
    )
    return {name: begin.astimezone(UTC).date() for name, begin in rows.all()}


async def _domain(db: AsyncSession, name: str) -> Domain:
    """The domain called ``name``, or 404."""
    domain = (
        await db.execute(select(Domain).where(Domain.name == name.lower()))
    ).scalar_one_or_none()
    if domain is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not_found")
    return domain


@router.get("/domains")
async def list_domains(db: DbDep) -> list[str]:
    """The names of every domain reports have arrived for, ignored ones included."""
    return list((await db.execute(select(Domain.name).order_by(Domain.name))).scalars())


@router.put("/domains/{name}")
async def update_domain(name: str, body: DomainIn, db: DbDep) -> DomainSettingsOut:
    """Ignore a domain, or follow it again.

    Its reports are kept either way. Ignoring resolves its alerts at once rather than at the next
    evaluation; following it again asks the fetcher to check its records now.
    """
    domain = await _domain(db, name)
    if body.ignored and not domain.ignored:
        await db.execute(
            update(Alert)
            .where(Alert.domain_id == domain.id, Alert.status != "resolved")
            .values(status="resolved", resolved_at=utcnow())
        )
    elif domain.ignored and not body.ignored:
        db.add(FetchRequest(kind="dns"))
    domain.ignored = body.ignored
    await db.flush()
    return DomainSettingsOut(name=domain.name, ignored=domain.ignored)


@router.get("/overview")
async def overview(db: DbDep, days: Days = 30) -> OverviewOut:
    """Every domain's volume, pass rate, policy, readiness and open alerts."""
    since, until = _period(days)
    followed = await followed_domains(db)
    ids = [domain.id for domain in followed]
    scope = Scope(domain_ids=ids, since=since, until=None)
    thresholds = await _thresholds(db)
    core = await core_report(db, scope, thresholds)
    series = {
        s.domain: s.days
        for s in await daily_series(db, Scope(domain_ids=ids, since=since, until=until))
    }
    readiness = {r.domain: r.verdict for r in await enforcement_readiness(db, scope, thresholds)}
    policies = {p.domain: p for p in core.policies}
    open_alerts = dict(
        (
            await db.execute(
                select(Domain.name, func.count(Alert.id))
                .join(Alert, Alert.domain_id == Domain.id)
                .where(Alert.status == "open")
                .group_by(Domain.name)
            )
        ).all()
    )
    last_end = dict(
        (
            await db.execute(
                select(Domain.name, func.max(Report.end)).join(Report).group_by(Domain.name)
            )
        ).all()
    )
    last_day = await _last_report_days(db)
    totals = {t.domain: t for t in core.domains}
    cards = []
    for name in (domain.name for domain in followed):
        total = totals.get(name)
        policy = policies.get(name)
        messages = total.messages if total else 0
        aligned = total.aligned_pass if total else 0
        cards.append(
            DomainCard(
                name=name,
                messages=messages,
                aligned_pass=aligned,
                fail=messages - aligned,
                pass_rate=aligned / messages if messages else None,
                policy=policy.p if policy else None,
                pct=policy.pct if policy else None,
                policy_status=policy.status if policy else None,
                readiness=readiness.get(name),
                open_alerts=open_alerts.get(name, 0),
                last_report_end=last_end.get(name),
                last_report_day=last_day.get(name),
                days=series.get(name) or _no_mail(since, until),
            )
        )
    kinds = dict(
        (
            await db.execute(
                select(Alert.kind, func.count())
                .outerjoin(Domain, Domain.id == Alert.domain_id)
                .where(Alert.status == "open", or_(Domain.id.is_(None), Domain.ignored.is_(False)))
                .group_by(Alert.kind)
            )
        ).all()
    )
    return OverviewOut(
        since=since,
        until=until,
        domains=cards,
        ignored_domains=sorted(
            (await db.execute(select(Domain.name).where(Domain.ignored.is_(True)))).scalars()
        ),
        alerts=AlertCounts(
            actionable=kinds.get("actionable", 0),
            suspicious=kinds.get("suspicious", 0),
            operational=kinds.get("operational", 0),
        ),
        reports=core.overview.reports,
        messages=core.totals.messages,
        aligned_pass=core.totals.aligned_pass,
    )


@router.get("/domains/{name}")
async def domain_detail(name: str, db: DbDep, days: Days = 30) -> DomainOut:
    """One domain in depth: figures, senders, readiness, coverage, DNS and its alerts."""
    domain = await _domain(db, name)
    since, until = _period(days)
    scope = Scope(domain_ids=[domain.id], since=since, until=None)
    thresholds = await _thresholds(db)
    checks = await latest_dns_checks(db, [domain.id])
    check = checks[0][1] if checks else None
    published = published_policy(check) if check else None
    mismatches = await policy_mismatches(db, {domain.id: published}, scope)
    series = await daily_series(db, Scope(domain_ids=[domain.id], since=since, until=until))
    readiness = await enforcement_readiness(db, scope, thresholds)
    coverage = await reporter_coverage(db, scope, thresholds)
    alerts = (
        await db.execute(
            select(Alert)
            .where(Alert.domain_id == domain.id, Alert.status != "resolved")
            .order_by(Alert.first_seen.desc())
        )
    ).scalars()
    return DomainOut(
        name=domain.name,
        ignored=domain.ignored,
        since=since,
        until=until,
        last_report_day=(await _last_report_days(db)).get(domain.name),
        core=await core_report(db, scope, thresholds),
        days=series[0].days if series else _no_mail(since, until),
        senders=await sender_inventory(db, scope),
        forwarding=await forwarding_report(db, scope, thresholds),
        readiness=readiness[0] if readiness else None,
        coverage=coverage[0] if coverage else None,
        subdomains=await subdomain_traffic(db, scope),
        selectors=await dkim_selectors(db, scope),
        failing_subnets=await all_failing_subnets(db, scope, thresholds),
        countries=await all_country_totals(db, scope, thresholds),
        dns=DnsState(check.checked_at, check.result, check.changes) if check else None,
        mismatch=mismatches[0] if mismatches else None,
        alerts=[alert_out(alert) for alert in alerts],
    )
