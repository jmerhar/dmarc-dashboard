"""The summary dmarc-report prints: totals, policies, failing sources and the flags.

The numbers follow the dmarc-report shell tool exactly, so the two agree on the same archive
(the tool: https://github.com/jmerhar/scripts/tree/main/scripts/utility/dmarc-report):

* *aligned pass* is the receiver's ``policy_evaluated`` DKIM or SPF verdict being ``pass``, which
  is what DMARC enforced; everything else is a failure;
* *authenticated* is any SPF or DKIM check passing, aligned or not;
* percentages are whole numbers rounded down;
* a domain's latest policy is the one its latest report saw, with absent ``sp``, ``np``, ``pct``,
  ``adkim`` and ``aspf`` filled in by RFC 7489's defaults.

The flags fall into the tool's categories. ``policy``, ``align`` and ``config`` are actionable,
the condition for the tool's exit status 2; ``spoof`` is forgery the policy deals with, and
``info`` is context.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import IpInfo
from .common import (
    PolicyRow,
    Row,
    Scope,
    Thresholds,
    latest_policies,
    load_ip_info,
    load_policies,
    load_records,
    percent,
    subnet_of,
)

#: The flag categories in the order they are listed, with the severity each carries.
CATEGORIES = {
    "policy": "actionable",
    "align": "actionable",
    "config": "actionable",
    "spoof": "spoofing",
    "info": "info",
}

#: The dispositions DMARC defines, in the order they are listed.
DISPOSITIONS = ("none", "quarantine", "reject")

#: The results that mean the check itself broke rather than failed.
ERROR_RESULTS = ("temperror", "permerror")


@dataclass(frozen=True)
class ReporterCount:
    """How many reports one reporter sent."""

    org_name: str
    reports: int


@dataclass(frozen=True)
class Overview:
    """What the reports in scope amount to."""

    reports: int
    records: int
    messages: int
    #: The begin of the earliest and of the latest report; None without reports.
    first_begin: datetime | None
    last_begin: datetime | None
    #: Busiest first.
    reporters: list[ReporterCount]
    #: By name.
    domains: list[str]


@dataclass(frozen=True)
class Totals:
    """Messages by DMARC outcome and by what receivers did with them."""

    messages: int
    aligned_pass: int
    fail: int
    #: Whole percent of messages that failed, rounded down.
    fail_percent: int
    #: Messages per disposition, those DMARC defines first, only the ones that occurred.
    dispositions: dict[str, int]


@dataclass(frozen=True)
class DomainPolicy:
    """The policy a domain's latest report saw, with RFC 7489's defaults filled in."""

    domain_id: int
    domain: str
    p: str
    sp: str
    np: str
    pct: int
    adkim: str
    aspf: str
    #: ``enforcing`` at p=reject, ``partial`` at p=quarantine, ``not_enforcing`` otherwise.
    status: str
    #: The begin of the report it comes from, and who sent that report.
    seen_at: datetime
    reporter: str


@dataclass(frozen=True)
class PolicyChange:
    """A policy as reporters first saw it, and the policy's fields."""

    since: datetime
    reporter: str
    p: str
    sp: str
    np: str
    pct: int
    adkim: str
    aspf: str
    signature: str


@dataclass(frozen=True)
class PolicyHistory:
    """A domain's policy over time: one entry each time the effective policy differs."""

    domain_id: int
    domain: str
    changes: list[PolicyChange]
    #: Whether there was more than one policy, which is when dmarc-report lists the domain.
    changed: bool


@dataclass(frozen=True)
class DomainTotals:
    """One domain's messages by DMARC outcome."""

    domain_id: int
    domain: str
    messages: int
    aligned_pass: int
    fail: int
    fail_percent: int


@dataclass(frozen=True)
class UnalignedAuth:
    """Messages that authenticated on a domain but failed DMARC alignment."""

    header_from: str | None
    auth_domain: str
    messages: int


@dataclass(frozen=True)
class FailingSubnet:
    """A source range that sent mail failing DMARC."""

    subnet: str
    messages: int
    #: The range's busiest failing address, which the country is looked up for.
    representative_ip: str
    #: The representative's country, None when it has not been looked up or is unknown.
    country: str | None
    #: How many distinct failing addresses the range holds.
    sources: int
    #: The network most of the range's looked-up failing addresses belong to, and its name;
    #: None when none of them has been looked up or none has a known network.
    asn: int | None = None
    as_org: str | None = None


@dataclass(frozen=True)
class CountryTotal:
    """Failing volume from one country; None stands for ranges no lookup placed."""

    country: str | None
    messages: int
    ranges: int


@dataclass(frozen=True)
class Flag:
    """Something worth a person's attention.

    ``message`` is dmarc-report's wording; ``code`` and ``params`` carry the same for an
    interface that words it itself.
    """

    category: str
    #: ``actionable``, ``spoofing`` or ``info``, from the category.
    severity: str
    code: str
    message: str
    domain: str | None
    params: dict[str, Any]


@dataclass(frozen=True)
class CoreReport:
    """Everything dmarc-report prints for the reports in scope."""

    overview: Overview
    totals: Totals
    policies: list[DomainPolicy]
    policy_history: list[PolicyHistory]
    #: Busiest first.
    domains: list[DomainTotals]
    #: Busiest first.
    unaligned: list[UnalignedAuth]
    auth_error_messages: int
    aligned_blocked_messages: int
    spoofing_messages: int
    #: How many failing ranges there are in all; ``failing_subnets`` holds the busiest.
    failing_subnet_count: int
    failing_subnets: list[FailingSubnet]
    countries: list[CountryTotal]
    flags: list[Flag]
    #: Whether a policy, alignment or config flag was raised: dmarc-report's exit status 2.
    actionable: bool


def overview(rows: Sequence[Row], policies: Sequence[PolicyRow]) -> Overview:
    """The run overview: reports, records, messages, span, reporters and domains."""
    reporters = Counter(row.org_name for row in policies)
    return Overview(
        reports=len(policies),
        records=len(rows),
        messages=sum(row.count for row in rows),
        first_begin=min((row.begin for row in policies), default=None),
        last_begin=max((row.begin for row in policies), default=None),
        reporters=[
            ReporterCount(org, count)
            for org, count in sorted(reporters.items(), key=lambda item: (-item[1], item[0]))
        ],
        domains=sorted({row.domain for row in policies}),
    )


def totals(rows: Sequence[Row]) -> Totals:
    """Messages by aligned outcome and by disposition."""
    passed = sum(row.count for row in rows if row.aligned)
    failed = sum(row.count for row in rows if not row.aligned)
    by_disposition: Counter[str] = Counter()
    for row in rows:
        by_disposition[row.disposition] += row.count
    order = [*DISPOSITIONS, *sorted(set(by_disposition) - set(DISPOSITIONS))]
    return Totals(
        messages=passed + failed,
        aligned_pass=passed,
        fail=failed,
        fail_percent=percent(failed, passed + failed),
        dispositions={name: by_disposition[name] for name in order if name in by_disposition},
    )


def domain_policies(policies: Sequence[PolicyRow]) -> list[DomainPolicy]:
    """Each domain's latest policy, by domain name."""
    latest = latest_policies(policies)
    result = []
    for row in sorted(latest.values(), key=lambda item: item.domain):
        policy = row.policy
        status = {"reject": "enforcing", "quarantine": "partial"}.get(policy.p, "not_enforcing")
        result.append(
            DomainPolicy(
                domain_id=row.domain_id,
                domain=row.domain,
                p=policy.p,
                sp=policy.sp,
                np=policy.np,
                pct=policy.pct,
                adkim=policy.adkim,
                aspf=policy.aspf,
                status=status,
                seen_at=row.begin,
                reporter=row.org_name,
            )
        )
    return result


def policy_history(policies: Sequence[PolicyRow]) -> list[PolicyHistory]:
    """Each domain's policy changes, oldest first, by domain name.

    Reports from every reporter are read in begin order, as dmarc-report reads them, so a
    reporter still serving a cached record after a change reads as the policy changing back.
    """
    by_domain: dict[int, list[PolicyRow]] = defaultdict(list)
    for row in policies:
        by_domain[row.domain_id].append(row)
    result = []
    for rows in sorted(by_domain.values(), key=lambda items: items[0].domain):
        changes: list[PolicyChange] = []
        for row in rows:
            policy = row.policy
            if changes and changes[-1].signature == policy.signature:
                continue
            changes.append(
                PolicyChange(
                    since=row.begin,
                    reporter=row.org_name,
                    p=policy.p,
                    sp=policy.sp,
                    np=policy.np,
                    pct=policy.pct,
                    adkim=policy.adkim,
                    aspf=policy.aspf,
                    signature=policy.signature,
                )
            )
        result.append(PolicyHistory(rows[0].domain_id, rows[0].domain, changes, len(changes) > 1))
    return result


def domain_totals(rows: Sequence[Row]) -> list[DomainTotals]:
    """Each domain with records, by messages, busiest first."""
    names: dict[int, str] = {}
    messages: Counter[int] = Counter()
    passed: Counter[int] = Counter()
    for row in rows:
        names[row.domain_id] = row.domain
        messages[row.domain_id] += row.count
        if row.aligned:
            passed[row.domain_id] += row.count
    result = [
        DomainTotals(
            domain_id=domain_id,
            domain=names[domain_id],
            messages=messages[domain_id],
            aligned_pass=passed[domain_id],
            fail=messages[domain_id] - passed[domain_id],
            fail_percent=percent(messages[domain_id] - passed[domain_id], messages[domain_id]),
        )
        for domain_id in names
    ]
    return sorted(result, key=lambda item: (-item.messages, item.domain))


def unaligned_auth(rows: Sequence[Row]) -> list[UnalignedAuth]:
    """Messages that authenticated but failed alignment, per header-from and passing domain.

    A record counts once for each distinct domain that passed, so a message passing DKIM and
    SPF on the same domain counts once. Busiest first.
    """
    counts: Counter[tuple[str | None, str]] = Counter()
    for row in rows:
        if row.aligned or not row.authenticated:
            continue
        for domain in row.passing():
            counts[(row.header_from, domain)] += row.count
    return [
        UnalignedAuth(header_from, auth_domain, messages)
        for (header_from, auth_domain), messages in sorted(
            counts.items(), key=lambda item: (-item[1], item[0][0] or "", item[0][1])
        )
    ]


def auth_error_messages(rows: Sequence[Row]) -> int:
    """Messages with at least one SPF or DKIM temperror or permerror."""
    return sum(
        row.count for row in rows if any(check.result in ERROR_RESULTS for check in row.checks)
    )


def aligned_blocked_messages(rows: Sequence[Row]) -> int:
    """Messages that passed DMARC yet were quarantined or rejected."""
    return sum(row.count for row in rows if row.aligned and row.disposition != "none")


def spoofing_messages(rows: Sequence[Row]) -> int:
    """Messages that failed DMARC with no check passing at all."""
    return sum(row.count for row in rows if not row.aligned and not row.authenticated)


def failing_subnets(
    rows: Sequence[Row], ip_info: Mapping[str, IpInfo], thresholds: Thresholds
) -> list[FailingSubnet]:
    """Every range that sent failing mail, busiest first.

    Each range's representative is its busiest failing address; of addresses equally busy, the
    one seen last, as in dmarc-report, which keeps the last record of the highest count.
    """
    messages: Counter[str] = Counter()
    best: dict[str, tuple[int, str]] = {}
    sources: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        if row.aligned or not row.source_ip:
            continue
        subnet = subnet_of(row.source_ip, thresholds.ipv4_prefix, thresholds.ipv6_prefix)
        messages[subnet] += row.count
        sources[subnet].add(row.source_ip)
        if subnet not in best or row.count >= best[subnet][0]:
            best[subnet] = (row.count, row.source_ip)
    result = []
    for subnet, count in messages.items():
        representative = best[subnet][1]
        info = ip_info.get(representative)
        asn, as_org = _common_network(sources[subnet], ip_info)
        result.append(
            FailingSubnet(
                subnet=subnet,
                messages=count,
                representative_ip=representative,
                country=info.country if info else None,
                sources=len(sources[subnet]),
                asn=asn,
                as_org=as_org,
            )
        )
    return sorted(result, key=lambda item: (-item.messages, item.subnet))


def _common_network(
    addresses: set[str], ip_info: Mapping[str, IpInfo]
) -> tuple[int | None, str | None]:
    """The network most of ``addresses`` belong to, with its name, among those looked up.

    Addresses count once each; of networks equally common, the lowest number wins, so the
    choice does not depend on the order the addresses were seen in. The name is the one most
    of that network's addresses carry, since a lookup database can rename an organisation
    between downloads.
    """
    networks: Counter[int] = Counter()
    names: dict[int, Counter[str]] = defaultdict(Counter)
    for address in addresses:
        info = ip_info.get(address)
        if info is None or info.asn is None:
            continue
        networks[info.asn] += 1
        if info.as_org:
            names[info.asn][info.as_org] += 1
    if not networks:
        return None, None
    asn = min(networks, key=lambda number: (-networks[number], number))
    org = min(names[asn], key=lambda name: (-names[asn][name], name), default=None)
    return asn, org


def country_totals(subnets: Sequence[FailingSubnet]) -> list[CountryTotal]:
    """Failing volume per country of each range's representative, busiest first.

    Equal volumes order by name, with unplaced ranges named ``unknown`` as dmarc-report sorts
    them.
    """
    messages: Counter[str | None] = Counter()
    ranges: Counter[str | None] = Counter()
    for subnet in subnets:
        messages[subnet.country] += subnet.messages
        ranges[subnet.country] += 1
    result = [CountryTotal(country, count, ranges[country]) for country, count in messages.items()]
    return sorted(result, key=lambda item: (-item.messages, item.country or "unknown"))


def _flag(category: str, code: str, message: str, domain: str | None, **params: Any) -> Flag:
    """A flag of ``category``, with the severity the category carries."""
    return Flag(category, CATEGORIES[category], code, message, domain, params)


def flags(
    policies: Sequence[DomainPolicy],
    total: Totals,
    unaligned: Sequence[UnalignedAuth],
    auth_errors: int,
    aligned_blocked: int,
    spoofing: int,
    thresholds: Thresholds,
) -> list[Flag]:
    """The flags dmarc-report raises, in its order: by category, then as each is found."""
    raised: list[Flag] = []
    for policy in policies:
        name = policy.domain
        if policy.p not in ("reject", "quarantine"):
            message = f"{name} is at p={policy.p} — mail claiming this domain is NOT protected."
            raised.append(_flag("policy", "not_enforcing", message, name, p=policy.p))
        elif policy.p == "quarantine":
            message = (
                f"{name} is at p=quarantine — consider moving to p=reject once senders are covered."
            )
            raised.append(_flag("policy", "quarantine", message, name, p=policy.p))
        if policy.pct != 100:
            message = (
                f"{name} applies its policy to only pct={policy.pct}% of mail"
                " — the rest is unprotected."
            )
            raised.append(_flag("policy", "partial_pct", message, name, pct=policy.pct))
    for item in unaligned:
        message = (
            f"{item.messages} msg for {item.header_from or '<none>'} authenticated on"
            f" {item.auth_domain} but did NOT align — legit sender to configure, or ESP abuse."
        )
        raised.append(
            _flag(
                "align",
                "unaligned",
                message,
                item.header_from,
                messages=item.messages,
                header_from=item.header_from,
                auth_domain=item.auth_domain,
            )
        )
    if auth_errors:
        message = (
            f"{auth_errors} msg saw an SPF/DKIM temperror or permerror"
            " — check DNS records and DKIM key publication."
        )
        raised.append(_flag("config", "auth_error", message, None, messages=auth_errors))
    if aligned_blocked:
        message = (
            f"{aligned_blocked} msg passed DMARC alignment yet were quarantined/rejected"
            " — review those receivers."
        )
        raised.append(_flag("align", "aligned_blocked", message, None, messages=aligned_blocked))
    if spoofing:
        message = (
            f"{spoofing} msg failed with NO valid authentication (spoofing/forgery)."
            " If your policy is at reject/quarantine these are being blocked."
        )
        raised.append(_flag("spoof", "spoofing", message, None, messages=spoofing))
    if total.messages and total.fail_percent >= thresholds.warn_rate:
        message = (
            f"Overall DMARC fail rate is {total.fail_percent}% (>= {thresholds.warn_rate}%"
            " threshold); see the spoofing breakdown below."
        )
        raised.append(
            _flag(
                "info",
                "fail_rate",
                message,
                None,
                fail_percent=total.fail_percent,
                warn_rate=thresholds.warn_rate,
            )
        )
    order = list(CATEGORIES)
    return sorted(raised, key=lambda flag: order.index(flag.category))


def build_core_report(
    rows: Sequence[Row],
    policies: Sequence[PolicyRow],
    ip_info: Mapping[str, IpInfo],
    thresholds: Thresholds,
) -> CoreReport:
    """The core report from rows already loaded."""
    total = totals(rows)
    latest = domain_policies(policies)
    unaligned = unaligned_auth(rows)
    errors = auth_error_messages(rows)
    blocked = aligned_blocked_messages(rows)
    spoofed = spoofing_messages(rows)
    subnets = failing_subnets(rows, ip_info, thresholds)
    raised = flags(latest, total, unaligned, errors, blocked, spoofed, thresholds)
    return CoreReport(
        overview=overview(rows, policies),
        totals=total,
        policies=latest,
        policy_history=policy_history(policies),
        domains=domain_totals(rows),
        unaligned=unaligned,
        auth_error_messages=errors,
        aligned_blocked_messages=blocked,
        spoofing_messages=spoofed,
        failing_subnet_count=len(subnets),
        failing_subnets=subnets[: thresholds.top_n],
        countries=country_totals(subnets)[: thresholds.top_n],
        flags=raised,
        actionable=any(flag.severity == "actionable" for flag in raised),
    )


async def _failing_rows(
    db: AsyncSession, scope: Scope
) -> tuple[list[Row], list[PolicyRow], dict[str, IpInfo]]:
    """The records and policies in scope, and what is known about the failing sources."""
    rows = await load_records(db, scope)
    policies = await load_policies(db, scope)
    ip_info = await load_ip_info(db, (row.source_ip for row in rows if not row.aligned))
    return rows, policies, ip_info


async def core_report(
    db: AsyncSession, scope: Scope | None = None, thresholds: Thresholds | None = None
) -> CoreReport:
    """dmarc-report's summary of the reports in ``scope``."""
    rows, policies, ip_info = await _failing_rows(db, scope or Scope())
    return build_core_report(rows, policies, ip_info, thresholds or Thresholds())


async def all_failing_subnets(
    db: AsyncSession, scope: Scope | None = None, thresholds: Thresholds | None = None
) -> list[FailingSubnet]:
    """Every failing range in ``scope``, busiest first: dmarc-report's ``--all`` listing."""
    rows, _, ip_info = await _failing_rows(db, scope or Scope())
    return failing_subnets(rows, ip_info, thresholds or Thresholds())


async def all_country_totals(
    db: AsyncSession, scope: Scope | None = None, thresholds: Thresholds | None = None
) -> list[CountryTotal]:
    """Failing volume for every country in ``scope``: ``--by-country --all``."""
    return country_totals(await all_failing_subnets(db, scope, thresholds))
