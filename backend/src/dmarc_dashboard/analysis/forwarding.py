"""Failing mail that was forwarded or went through a mailing list, told apart from spoofing.

Forwarding breaks SPF, since the forwarder's address is not in the domain's record, and a list
that rewrites the subject or footer breaks DKIM; either way DMARC fails on mail that was genuine.
A failing record is put in the first category that fits:

1. the receiver's own reason, when it gave one of :data:`FORWARDING_REASONS`;
2. ``known_forwarder``: the identification function knows the source as a forwarder;
3. ``dkim_broken``: a DKIM signature for the header-from domain was present but did not verify,
   which is what modification in transit leaves behind;
4. ``unaligned``: something authenticated, but not as the domain;
5. ``spoofing``: nothing authenticated at all.

The first three are forwarding.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from ..senders import guess_sender
from .common import (
    FORWARDING_REASONS,
    Identify,
    Row,
    Scope,
    SenderGuessLike,
    Thresholds,
    identify_rows,
    load_ip_info,
    load_records,
    relaxed_aligned,
)

#: The categories that mean forwarding rather than a sender's fault or forgery.
FORWARDING = (*FORWARDING_REASONS, "known_forwarder", "dkim_broken")

#: Every category, in the order they are tried and listed.
CATEGORIES = (*FORWARDING, "unaligned", "spoofing")


@dataclass(frozen=True)
class CategoryTotal:
    """The failing mail in one category."""

    category: str
    #: Whether the category is forwarding rather than misconfiguration or forgery.
    forwarding: bool
    messages: int
    records: int
    sources: int


@dataclass(frozen=True)
class DomainForwarding:
    """One domain's failing mail, split into forwarding, misconfiguration and spoofing."""

    domain_id: int
    domain: str
    failing: int
    forwarded: int
    unaligned: int
    spoofing: int


@dataclass(frozen=True)
class ForwardedSource:
    """A source whose failing mail looks forwarded."""

    domain_id: int
    domain: str
    source_ip: str
    sender_key: str
    sender_name: str
    category: str
    messages: int


@dataclass(frozen=True)
class ForwardingReport:
    """The failing mail in scope by category."""

    failing_messages: int
    forwarded_messages: int
    #: Every category, including empty ones, in :data:`CATEGORIES` order.
    categories: list[CategoryTotal]
    #: Busiest first.
    domains: list[DomainForwarding]
    #: The busiest forwarding sources, ``top_n`` of them.
    sources: list[ForwardedSource]


def classify(row: Row, guess: SenderGuessLike) -> str:
    """The category of one failing record."""
    for reason in FORWARDING_REASONS:
        if reason in row.reasons:
            return reason
    if guess.kind == "forwarder":
        return "known_forwarder"
    if any(
        check.kind == "dkim"
        and check.result != "pass"
        and check.domain
        and relaxed_aligned(check.domain, row.from_domain, row.domain)
        for check in row.checks
    ):
        return "dkim_broken"
    return "unaligned" if row.authenticated else "spoofing"


def build_forwarding(
    rows: Sequence[Row], guesses: Mapping[int, SenderGuessLike], thresholds: Thresholds
) -> ForwardingReport:
    """The forwarding report from rows already loaded and identified."""
    messages: Counter[str] = Counter()
    records: Counter[str] = Counter()
    sources: dict[str, set[str]] = defaultdict(set)
    names: dict[int, str] = {}
    per_domain: dict[int, Counter[str]] = defaultdict(Counter)
    per_source: Counter[tuple[int, str, str, str]] = Counter()
    sender_names: dict[str, str] = {}
    for row in rows:
        if row.aligned:
            continue
        guess = guesses[row.id]
        category = classify(row, guess)
        messages[category] += row.count
        records[category] += 1
        sources[category].add(row.source_ip)
        names[row.domain_id] = row.domain
        bucket = "forwarded" if category in FORWARDING else category
        per_domain[row.domain_id][bucket] += row.count
        if category in FORWARDING:
            per_source[(row.domain_id, row.source_ip, guess.key, category)] += row.count
            sender_names[guess.key] = guess.name
    domains = [
        DomainForwarding(
            domain_id=domain_id,
            domain=names[domain_id],
            failing=sum(counts.values()),
            forwarded=counts["forwarded"],
            unaligned=counts["unaligned"],
            spoofing=counts["spoofing"],
        )
        for domain_id, counts in per_domain.items()
    ]
    top = sorted(per_source.items(), key=lambda item: (-item[1], item[0]))[: thresholds.top_n]
    return ForwardingReport(
        failing_messages=sum(messages.values()),
        forwarded_messages=sum(messages[category] for category in FORWARDING),
        categories=[
            CategoryTotal(
                category,
                category in FORWARDING,
                messages[category],
                records[category],
                len(sources[category]),
            )
            for category in CATEGORIES
        ],
        domains=sorted(domains, key=lambda item: (-item.failing, item.domain)),
        sources=[
            ForwardedSource(
                domain_id=domain_id,
                domain=names[domain_id],
                source_ip=ip,
                sender_key=key,
                sender_name=sender_names[key],
                category=category,
                messages=count,
            )
            for (domain_id, ip, key, category), count in top
        ],
    )


async def forwarding_report(
    db: AsyncSession,
    scope: Scope | None = None,
    thresholds: Thresholds | None = None,
    *,
    identify: Identify = guess_sender,
) -> ForwardingReport:
    """The failing mail in ``scope``, split into forwarding, misconfiguration and spoofing."""
    rows = await load_records(db, scope or Scope())
    failing = [row for row in rows if not row.aligned]
    ip_info = await load_ip_info(db, (row.source_ip for row in failing))
    guesses = identify_rows(failing, ip_info, identify)
    return build_forwarding(rows, guesses, thresholds or Thresholds())
