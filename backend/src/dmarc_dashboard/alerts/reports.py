"""Conditions found in the reports themselves: alignment problems, anomalies, failing senders.

Each looks at a recent window (``alert_window_days``), so a condition clears on its own once the
reports that showed it age out. The domain's own policy is judged from its DNS check rather than
from what reporters saw, which can lag behind a change by days.

Anyone can mail the reporting address, so a report can name any header-from domain, passing
domain or source. The alerts that carry such values in their keys are capped per domain: the
busiest :data:`MAX_KEYED` each get an alert and the rest are summed up in one, so forged reports
cannot open alerts without bound.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..analysis import Scope, Thresholds
from ..analysis.core import core_report
from ..analysis.inventory import sender_inventory
from ..analysis.mismatch import policy_mismatches
from ..analysis.trends import anomalies
from ..appconfig import read_config
from ..dnsstate import followed_domains, latest_dns_checks, published_policy
from ..models import DnsCheck, Domain
from ..thresholds import resolve
from .engine import Condition, day_name

#: Days back from today whose anomalies are raised: reports arrive a day or two after the day
#: they cover, so the newest days are usually still incomplete.
ANOMALY_DAYS = 3
#: Days after a change to the published record during which reporters may still show the old one.
MISMATCH_GRACE = timedelta(days=3)
#: Alerts per domain, of each kind keyed by values a report names, before the rest are summed up.
MAX_KEYED = 10


def analysis_thresholds(overrides: dict) -> Thresholds:
    """The analysis's thresholds with the settings' overrides applied."""
    return Thresholds.from_overrides(resolve(overrides))


async def report_conditions(db: AsyncSession, now: datetime) -> list[Condition]:
    """What the recent reports say needs attention, domain by domain."""
    config = await read_config(db)
    values = resolve(config.alert_thresholds)
    thresholds = analysis_thresholds(config.alert_thresholds)
    since = now - timedelta(days=int(values["alert_window_days"]))
    domains = await followed_domains(db)
    conditions: list[Condition] = []
    for domain in domains:
        scope = Scope(domain_ids=[domain.id], since=since, until=None)
        conditions += await _flag_conditions(db, domain, scope, thresholds)
        conditions += await _sender_conditions(db, domain, scope)
        conditions += await _anomaly_conditions(db, domain, now, thresholds)
    conditions += await _mismatch_conditions(db, domains, since, now)
    return conditions


async def _flag_conditions(
    db: AsyncSession, domain: Domain, scope: Scope, thresholds: Thresholds
) -> list[Condition]:
    """dmarc-report's actionable flags about alignment and authentication, for one domain."""
    report = await core_report(db, scope, thresholds)
    conditions: list[Condition] = []
    # dmarc-report lists the unaligned pairs busiest first.
    unaligned = [flag for flag in report.flags if flag.code == "unaligned"]
    listed = {id(flag) for flag in unaligned[:MAX_KEYED]}
    if len(unaligned) > MAX_KEYED:
        rest = unaligned[MAX_KEYED:]
        messages = sum(int(flag.params.get("messages") or 0) for flag in rest)
        conditions.append(
            Condition(
                key=f"report:{domain.name}:unaligned:others",
                kind="actionable",
                code="unaligned_others",
                domain=domain.name,
                title=(
                    f"{domain.name}: {messages} more messages authenticated as {len(rest)} other "
                    "domains but did not align; see the domain's page."
                ),
                details={"pairs": len(rest), "messages": messages},
            )
        )
    for flag in report.flags:
        params = flag.params
        if flag.code == "unaligned":
            if id(flag) not in listed:
                continue
            sender = params.get("auth_domain") or "an unknown domain"
            header_from = params.get("header_from") or domain.name
            conditions.append(
                Condition(
                    key=f"report:{domain.name}:unaligned:{header_from}:{sender}",
                    kind="actionable",
                    code="unaligned",
                    domain=domain.name,
                    title=(
                        f"{header_from}: {params.get('messages')} messages authenticated as "
                        f"{sender} but did not align, so DMARC failed them. Either a sender of "
                        "yours needs configuring, or someone is using that service to pose as you."
                    ),
                    details=dict(params),
                )
            )
        elif flag.code == "auth_error":
            conditions.append(
                Condition(
                    key=f"report:{domain.name}:auth_error",
                    kind="actionable",
                    code="auth_error",
                    domain=domain.name,
                    title=(
                        f"{domain.name}: {params.get('messages')} messages met an SPF or DKIM "
                        "temporary or permanent error; check the DNS records and DKIM keys."
                    ),
                    details=dict(params),
                )
            )
        elif flag.code == "aligned_blocked":
            conditions.append(
                Condition(
                    key=f"report:{domain.name}:aligned_blocked",
                    kind="actionable",
                    code="aligned_blocked",
                    domain=domain.name,
                    title=(
                        f"{domain.name}: {params.get('messages')} messages passed DMARC but "
                        "were still quarantined or rejected by the receiver."
                    ),
                    details=dict(params),
                )
            )
    return conditions


async def _sender_conditions(db: AsyncSession, domain: Domain, scope: Scope) -> list[Condition]:
    """Senders a person marked legitimate whose mail fails DMARC."""
    conditions: list[Condition] = []
    for sender in await sender_inventory(db, scope):
        if sender.legitimate is not True:
            continue
        for advice in sender.advice:
            if advice.code != "legitimate_failing":
                continue
            conditions.append(
                Condition(
                    key=f"sender:{domain.name}:{sender.key}:legitimate_failing",
                    kind="actionable",
                    code="legitimate_failing",
                    domain=domain.name,
                    title=f"{domain.name}: {sender.name}: {advice.message}",
                    details={"sender": sender.key, **advice.params},
                )
            )
    return conditions


async def _anomaly_conditions(
    db: AsyncSession, domain: Domain, now: datetime, thresholds: Thresholds
) -> list[Condition]:
    """Failing volume well above usual, and failing sources never seen before."""
    conditions: dict[str, Condition] = {}
    sources: dict[str, tuple[int, Condition]] = {}
    for back in range(1, ANOMALY_DAYS + 1):
        day = (now - timedelta(days=back)).date()
        found = await anomalies(db, [domain.id], day, thresholds)
        for spike in found.spikes:
            key = f"anomaly:{domain.name}:spike:{day.isoformat()}"
            times = f"{spike.factor:.1f} times" if spike.factor else "far above"
            conditions[key] = Condition(
                key=key,
                kind="suspicious",
                code="fail_spike",
                domain=domain.name,
                title=(
                    f"{domain.name}: {spike.fail} messages failed DMARC on {day_name(day)}, "
                    f"{times} the usual {spike.baseline_mean:.0f} a day."
                ),
                details={"day": day.isoformat(), "fail": spike.fail, "factor": spike.factor},
            )
        for source in found.new_sources:
            key = f"anomaly:{domain.name}:new:{source.kind}:{source.value}"
            what = {
                "subnet": f"the range {source.value}",
                "asn": f"network AS{source.value}" + (f" ({source.label})" if source.label else ""),
                "country": f"country {source.value}",
            }.get(source.kind, source.value)
            sources[key] = (
                source.messages,
                Condition(
                    key=key,
                    kind="suspicious",
                    code=f"new_failing_{source.kind}",
                    domain=domain.name,
                    title=(
                        f"{domain.name}: {source.messages} failing messages came from {what}, "
                        f"which sent no failing mail in the {thresholds.baseline_days} days before "
                        f"{day_name(day)}."
                    ),
                    details={"day": day.isoformat(), "kind": source.kind, "value": source.value},
                ),
            )
    busiest = sorted(sources.items(), key=lambda item: (-item[1][0], item[0]))
    for _, (_, condition) in busiest[:MAX_KEYED]:
        conditions[condition.key] = condition
    if len(busiest) > MAX_KEYED:
        rest = busiest[MAX_KEYED:]
        messages = sum(count for _, (count, _) in rest)
        key = f"anomaly:{domain.name}:new:others"
        conditions[key] = Condition(
            key=key,
            kind="suspicious",
            code="new_failing_others",
            domain=domain.name,
            title=(
                f"{domain.name}: {messages} more failing messages came from {len(rest)} other "
                "ranges, networks or countries that sent no failing mail before; see the "
                "domain's page."
            ),
            details={"sources": len(rest), "messages": messages},
        )
    return list(conditions.values())


async def _mismatch_conditions(
    db: AsyncSession, domains: list[Domain], since: datetime, now: datetime
) -> list[Condition]:
    """Receivers applying a different policy than the one published, once caches have caught up."""
    published: dict[int, dict | None] = {}
    names = {domain.name: domain.id for domain in domains}
    for name, check in await latest_dns_checks(db):
        if name not in names or await _changed_recently(db, names[name], now):
            continue
        policy = published_policy(check)
        if policy is not None:
            published[names[name]] = policy
    if not published:
        return []
    conditions: list[Condition] = []
    scope = Scope(domain_ids=list(published), since=since, until=None)
    for mismatch in await policy_mismatches(db, published, scope):
        if not mismatch.mismatch:
            continue
        differences = ", ".join(
            f"{d.field}={d.reported} instead of {d.published}" for d in mismatch.differences
        )
        conditions.append(
            Condition(
                key=f"mismatch:{mismatch.domain}",
                kind="actionable",
                code="policy_mismatch",
                domain=mismatch.domain,
                title=(
                    f"{mismatch.domain}: {mismatch.reporter} applied {differences}, although the "
                    "published record has not changed for days. Another DMARC record may be "
                    "answering for the domain."
                ),
                details={"reporter": mismatch.reporter},
            )
        )
    return conditions


async def _changed_recently(db: AsyncSession, domain_id: int, now: datetime) -> bool:
    """Whether a DNS check within the grace period found the DMARC record changed."""
    rows = await db.execute(
        select(DnsCheck.changes).where(
            DnsCheck.domain_id == domain_id, DnsCheck.checked_at >= now - MISMATCH_GRACE
        )
    )
    return any(
        change.get("code") in ("dmarc_changed", "dmarc_policy_weakened")
        for changes in rows.scalars()
        for change in changes
    )
