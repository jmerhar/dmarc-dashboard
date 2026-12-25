"""Whether each domain can tighten its policy without losing its own mail.

Readiness is judged on *legitimate* mail over a window (``Thresholds.readiness_days`` unless the
scope bounds it): mail from senders the person marked legitimate, and from unmarked senders that
authenticated as the domain on at least one message. Senders marked not legitimate never count.
What matters is the share of that mail which passes DMARC aligned, because that is the mail a
stricter policy would otherwise quarantine or reject.

Each possible step is costed in messages: moving ``p`` up, raising ``pct`` to 100, and switching
``adkim`` or ``aspf`` to strict, where an aligned pass survives only if the authenticated domain
is exactly the header-from domain.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Domain, SenderLabel
from ..senders import guess_sender
from .common import (
    Advice,
    Identify,
    Policy,
    Row,
    Scope,
    SenderGuessLike,
    Thresholds,
    identify_rows,
    latest_policies,
    load_ip_info,
    load_labels,
    load_policies,
    load_records,
    rate,
    relaxed_aligned,
    within,
)

#: How many failing legitimate senders a reason names.
_NAMED_SENDERS = 5


@dataclass(frozen=True)
class EnforcementStep:
    """What one policy change would do to the mail seen in the window."""

    #: The change, such as ``p=quarantine`` or ``adkim=s``.
    change: str
    #: Legitimate messages it would newly quarantine, reject or fail.
    legitimate_messages: int
    #: Other messages it would newly act on: the forgery it is for.
    other_messages: int
    #: The legitimate senders affected, busiest first.
    legitimate_senders: list[str]


@dataclass(frozen=True)
class SenderFailure:
    """A legitimate sender with mail that failed DMARC."""

    key: str
    name: str
    messages: int
    failing: int


@dataclass(frozen=True)
class DomainReadiness:
    """One domain's readiness to enforce."""

    domain_id: int
    domain: str
    since: datetime
    until: datetime
    #: The effective policy of the latest report in the window; None without reports.
    policy: Policy | None
    messages: int
    legitimate_messages: int
    legitimate_aligned: int
    #: ``legitimate_aligned`` as a fraction of ``legitimate_messages``.
    legitimate_rate: float | None
    steps: list[EnforcementStep]
    failing_senders: list[SenderFailure]
    #: ``ready``, ``almost`` or ``not_yet``; ``no_reports`` when the window has none to judge.
    verdict: str
    reasons: list[Advice]


def _strict_dkim(row: Row) -> bool:
    """Whether the record still passes DMARC with ``adkim=s`` and ``aspf`` as it is."""
    exact = row.from_domain in row.passing("dkim")
    return (row.dkim == "pass" and exact) or row.spf == "pass"


def _strict_spf(row: Row) -> bool:
    """Whether the record still passes DMARC with ``aspf=s`` and ``adkim`` as it is."""
    exact = row.from_domain in row.passing("spf")
    return row.dkim == "pass" or (row.spf == "pass" and exact)


def _sampled_out(row: Row) -> bool:
    """Whether a failing record went unpunished for nothing but sampling."""
    return row.disposition == "none" and set(row.reasons) <= {"sampled_out"}


def legitimate_senders(
    rows: Sequence[Row],
    guesses: Mapping[int, SenderGuessLike],
    labels: Mapping[str, SenderLabel],
) -> set[tuple[str, int]]:
    """The (sender key, domain id) pairs whose mail counts as the domain's own."""
    result: set[tuple[str, int]] = set()
    for row in rows:
        key = guesses[row.id].key
        label = labels.get(key)
        if label is not None and label.legitimate is not None:
            if label.legitimate:
                result.add((key, row.domain_id))
            continue
        if any(
            within(domain, row.domain) or relaxed_aligned(domain, row.from_domain, row.domain)
            for domain in row.passing()
        ):
            result.add((key, row.domain_id))
    return result


def _step(
    change: str,
    rows: Sequence[Row],
    affected: Sequence[bool],
    legitimate: Sequence[bool],
    names: Sequence[str],
) -> EnforcementStep:
    """The cost of ``change``, given which records it would affect and which are legitimate."""
    own = 0
    other = 0
    senders: Counter[str] = Counter()
    for row, hit, is_own, name in zip(rows, affected, legitimate, names, strict=True):
        if not hit:
            continue
        if is_own:
            own += row.count
            senders[name] += row.count
        else:
            other += row.count
    ordered = sorted(senders.items(), key=lambda item: (-item[1], item[0]))
    return EnforcementStep(change, own, other, [name for name, _ in ordered])


def judge(
    domain_id: int,
    domain: str,
    since: datetime,
    until: datetime,
    policy: Policy | None,
    rows: Sequence[Row],
    guesses: Mapping[int, SenderGuessLike],
    labels: Mapping[str, SenderLabel],
    own: set[tuple[str, int]],
    thresholds: Thresholds,
) -> DomainReadiness:
    """One domain's readiness from its records in the window."""
    keys = [guesses[row.id].key for row in rows]
    names = [
        (labels[key].name if key in labels and labels[key].name else None) or guesses[row.id].name
        for key, row in zip(keys, rows, strict=True)
    ]
    legitimate = [(key, domain_id) in own for key in keys]
    messages = sum(row.count for row in rows)
    own_messages = sum(row.count for row, is_own in zip(rows, legitimate, strict=True) if is_own)
    own_aligned = sum(
        row.count for row, is_own in zip(rows, legitimate, strict=True) if is_own and row.aligned
    )
    failing = [not row.aligned for row in rows]
    steps: list[EnforcementStep] = []
    if policy is not None:
        if policy.p == "none":
            steps.append(_step("p=quarantine", rows, failing, legitimate, names))
        if policy.p in ("none", "quarantine"):
            steps.append(_step("p=reject", rows, failing, legitimate, names))
        if policy.p != "none" and policy.pct < 100:
            sampled = [not row.aligned and _sampled_out(row) for row in rows]
            steps.append(_step("pct=100", rows, sampled, legitimate, names))
        if policy.adkim != "s":
            broken = [row.aligned and not _strict_dkim(row) for row in rows]
            steps.append(_step("adkim=s", rows, broken, legitimate, names))
        if policy.aspf != "s":
            broken = [row.aligned and not _strict_spf(row) for row in rows]
            steps.append(_step("aspf=s", rows, broken, legitimate, names))

    totals: dict[str, list[int]] = {}
    sender_names: dict[str, str] = {}
    for row, key, name, is_own in zip(rows, keys, names, legitimate, strict=True):
        if not is_own:
            continue
        counts = totals.setdefault(key, [0, 0])
        counts[0] += row.count
        if not row.aligned:
            counts[1] += row.count
        sender_names[key] = name
    failures = sorted(
        (
            SenderFailure(key, sender_names[key], counts[0], counts[1])
            for key, counts in totals.items()
            if counts[1]
        ),
        key=lambda item: (-item.failing, item.key),
    )

    share = rate(own_aligned, own_messages)
    reasons: list[Advice] = []
    if policy is None:
        verdict = "no_reports"
        reasons.append(
            Advice("no_reports", f"No reports for {domain} in the window", {"domain": domain})
        )
    elif share is None:
        verdict = "ready"
        reasons.append(
            Advice(
                "no_legitimate_mail",
                f"No legitimate mail from {domain} in the window: enforcing blocks only"
                " mail that is not yours",
                {"domain": domain},
            )
        )
    else:
        if share >= thresholds.ready_rate:
            verdict = "ready"
        elif share >= thresholds.almost_rate:
            verdict = "almost"
        else:
            verdict = "not_yet"
        reasons.append(
            Advice(
                "pass_rate",
                f"{share * 100:.1f}% of legitimate mail passes DMARC aligned",
                {"rate": share},
            )
        )
        if failures:
            named = ", ".join(item.name for item in failures[:_NAMED_SENDERS])
            reasons.append(
                Advice(
                    "failing_senders",
                    f"Legitimate mail fails from {named}",
                    {"senders": [item.name for item in failures[:_NAMED_SENDERS]]},
                )
            )
    if policy is not None and policy.p == "reject" and policy.pct == 100:
        reasons.append(Advice("enforcing", f"{domain} already enforces p=reject", {}))
    return DomainReadiness(
        domain_id=domain_id,
        domain=domain,
        since=since,
        until=until,
        policy=policy,
        messages=messages,
        legitimate_messages=own_messages,
        legitimate_aligned=own_aligned,
        legitimate_rate=share,
        steps=steps,
        failing_senders=failures,
        verdict=verdict,
        reasons=reasons,
    )


async def enforcement_readiness(
    db: AsyncSession,
    scope: Scope | None = None,
    thresholds: Thresholds | None = None,
    *,
    identify: Identify = guess_sender,
    now: datetime | None = None,
) -> list[DomainReadiness]:
    """Every domain in ``scope``'s readiness to enforce, by domain name.

    The window ends at the scope's ``until`` (or ``now``) and starts at its ``since`` (or
    ``readiness_days`` before the end).
    """
    scope = scope or Scope()
    thresholds = thresholds or Thresholds()
    until = scope.until or now or datetime.now(UTC)
    since = scope.since or until - timedelta(days=thresholds.readiness_days)
    window = Scope(scope.domain_ids, since, until)
    query = select(Domain.id, Domain.name).order_by(Domain.name)
    if scope.domain_ids is not None:
        query = query.where(Domain.id.in_(scope.domain_ids))
    domains = (await db.execute(query)).all()
    rows = await load_records(db, window)
    policies = latest_policies(await load_policies(db, window))
    ip_info = await load_ip_info(db, (row.source_ip for row in rows))
    guesses = identify_rows(rows, ip_info, identify)
    labels = await load_labels(db, (guess.key for guess in guesses.values()))
    own = legitimate_senders(rows, guesses, labels)
    by_domain: dict[int, list[Row]] = defaultdict(list)
    for row in rows:
        by_domain[row.domain_id].append(row)
    return [
        judge(
            domain_id,
            name,
            since,
            until,
            policies[domain_id].policy if domain_id in policies else None,
            by_domain[domain_id],
            guesses,
            labels,
            own,
            thresholds,
        )
        for domain_id, name in domains
    ]
