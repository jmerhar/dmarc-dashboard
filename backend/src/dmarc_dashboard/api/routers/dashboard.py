"""The dashboard's views: every domain at a glance, and one domain in depth.

The figures come straight from :mod:`dmarc_dashboard.analysis`, over a period of whole days
ending now (``days``, 30 by default).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from jigkit.models import utcnow
from sqlalchemy import func, select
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
from ...dnsstate import latest_dns_checks, published_policy
from ...models import Alert, Domain, Report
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
    readiness: str | None
    open_alerts: int
    last_report_end: datetime | None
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
    since: datetime
    until: datetime
    core: CoreReport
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


@router.get("/domains")
async def list_domains(db: DbDep) -> list[str]:
    """The names of every domain reports have arrived for."""
    return list((await db.execute(select(Domain.name).order_by(Domain.name))).scalars())


@router.get("/overview")
async def overview(db: DbDep, days: Days = 30) -> OverviewOut:
    """Every domain's volume, pass rate, policy, readiness and open alerts."""
    since, until = _period(days)
    scope = Scope(since=since, until=None)
    thresholds = await _thresholds(db)
    core = await core_report(db, scope, thresholds)
    series = {s.domain: s.days for s in await daily_series(db, scope)}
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
    totals = {t.domain: t for t in core.domains}
    names = list((await db.execute(select(Domain.name).order_by(Domain.name))).scalars())
    cards = []
    for name in names:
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
                days=series.get(name, []),
            )
        )
    kinds = dict(
        (
            await db.execute(
                select(Alert.kind, func.count()).where(Alert.status == "open").group_by(Alert.kind)
            )
        ).all()
    )
    return OverviewOut(
        since=since,
        until=until,
        domains=cards,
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
    domain = (
        await db.execute(select(Domain).where(Domain.name == name.lower()))
    ).scalar_one_or_none()
    if domain is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not_found")
    since, until = _period(days)
    scope = Scope(domain_ids=[domain.id], since=since, until=None)
    thresholds = await _thresholds(db)
    checks = await latest_dns_checks(db, [domain.id])
    check = checks[0][1] if checks else None
    published = published_policy(check) if check else None
    mismatches = await policy_mismatches(db, {domain.id: published}, scope)
    series = await daily_series(db, scope)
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
        since=since,
        until=until,
        core=await core_report(db, scope, thresholds),
        days=series[0].days if series else [],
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
