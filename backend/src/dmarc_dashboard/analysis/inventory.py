"""The sender inventory: who sends mail as each domain, how it authenticates, and what to fix.

Records are grouped into senders by an identification function,
:func:`dmarc_dashboard.senders.guess_sender` unless the caller passes another, which reads a
source's reverse name, network, envelope sender and passing DKIM domains. The person's
:class:`~dmarc_dashboard.models.SenderLabel` for a sender's key renames it and says whether its
mail is theirs, which the advice takes into account.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import IpInfo, SenderLabel
from ..senders import guess_sender
from .common import (
    Advice,
    Identify,
    Row,
    Scope,
    SenderGuessLike,
    identify_rows,
    load_ip_info,
    load_labels,
    load_records,
    rate,
    relaxed_aligned,
)


@dataclass(frozen=True)
class DkimSignature:
    """A DKIM signing domain and selector a sender's mail carried."""

    domain: str
    selector: str | None
    messages: int
    #: Messages on which this signature passed.
    passed: int


@dataclass(frozen=True)
class SenderSummary:
    """One sender's mail across the domains in scope."""

    key: str
    #: The label's name when the person gave one, otherwise the guessed one.
    name: str
    guessed_name: str
    kind: str
    via: str
    label_name: str | None
    #: The person's verdict: True for theirs, False for not, None when undecided.
    legitimate: bool | None
    messages: int
    aligned_pass: int
    #: ``aligned_pass`` as a fraction of ``messages``; None when the records carry no messages.
    pass_rate: float | None
    #: Messages whose aligned DKIM (or SPF) verdict passed, and on which any DKIM (or SPF)
    #: check passed, aligned or not.
    dkim_aligned: int
    dkim_authenticated: int
    spf_aligned: int
    spf_authenticated: int
    #: Messages on which no check passed at all.
    unauthenticated: int
    dkim_signatures: list[DkimSignature]
    #: Domains SPF passed for.
    spf_domains: list[str]
    envelope_domains: list[str]
    header_from_domains: list[str]
    #: The policy domains it sent as.
    domains: list[str]
    countries: list[str]
    asns: list[int]
    #: Distinct source addresses.
    sources: int
    #: The begin of its first report and the end of its last.
    first_seen: datetime
    last_seen: datetime
    advice: list[Advice]


def advise(rows: Sequence[Row], legitimate: bool | None) -> list[Advice]:
    """What to do about one sender's mail, per policy domain it sends as."""
    by_domain: dict[str, list[Row]] = defaultdict(list)
    for row in rows:
        by_domain[row.domain].append(row)
    result: list[Advice] = []
    for domain in sorted(by_domain):
        result.extend(_advise_domain(domain, by_domain[domain], legitimate))
    return result


def _advise_domain(domain: str, rows: Sequence[Row], legitimate: bool | None) -> list[Advice]:
    """The advice for one sender's mail as ``domain``."""
    messages = sum(row.count for row in rows)
    aligned = sum(row.count for row in rows if row.aligned)
    dkim_aligned = sum(row.count for row in rows if row.dkim == "pass")
    spf_aligned = sum(row.count for row in rows if row.spf == "pass")
    authenticated = sum(row.count for row in rows if row.authenticated)
    passing: dict[str, None] = {}
    authed: dict[str, None] = {}
    unaligned_spf: dict[str, None] = {}
    selectors: dict[str, None] = {}
    for row in rows:
        for check in row.checks:
            if check.result != "pass" or not check.domain:
                continue
            authed[check.domain] = None
            is_aligned = relaxed_aligned(check.domain, row.from_domain, domain)
            if not is_aligned:
                passing[check.domain] = None
            if check.kind == "spf" and not is_aligned:
                unaligned_spf[check.domain] = None
            if check.kind == "dkim" and is_aligned and row.dkim == "pass" and check.selector:
                selectors[check.selector] = None
    found: list[Advice] = []
    if authenticated == 0 and legitimate is not True:
        found.append(
            Advice(
                "likely_spoofing",
                "Fails both checks and is not marked legitimate: likely spoofing",
                {"domain": domain, "messages": messages},
            )
        )
    elif aligned == 0 and authenticated:
        # A receiver judging strictly fails domains the relaxed rule here accepts, which leaves
        # only aligned-looking domains to name.
        auth_domains = list(passing or authed)
        names = ", ".join(auth_domains) or "an unnamed domain"
        found.append(
            Advice(
                "not_aligned",
                f"Authenticates as {names} but neither SPF nor DKIM aligns with {domain}:"
                f" add a DKIM key for d={domain} at this provider or a custom return-path",
                {"domain": domain, "auth_domains": auth_domains},
            )
        )
    if dkim_aligned and not spf_aligned and unaligned_spf:
        selector_names = ", ".join(selectors) or "an unnamed selector"
        spf_names = ", ".join(unaligned_spf)
        found.append(
            Advice(
                "dkim_only",
                f"DKIM passes and aligns for selector {selector_names} but SPF authenticates"
                f" {spf_names}, so alignment rests on DKIM alone",
                {
                    "domain": domain,
                    "selectors": list(selectors),
                    "spf_domains": list(unaligned_spf),
                },
            )
        )
    if spf_aligned and not dkim_aligned:
        found.append(
            Advice(
                "spf_only",
                f"SPF aligns but no DKIM signature aligns with {domain}, so forwarded mail"
                f" fails DMARC: sign with a DKIM key for d={domain}",
                {"domain": domain},
            )
        )
    if legitimate is True and 0 < aligned < messages:
        found.append(
            Advice(
                "legitimate_failing",
                f"Marked legitimate but {messages - aligned} of {messages} messages failed"
                f" DMARC for {domain}",
                {"domain": domain, "failed": messages - aligned, "messages": messages},
            )
        )
    if legitimate is False and aligned:
        found.append(
            Advice(
                "not_legitimate_passing",
                f"Marked not legitimate but {aligned} messages passed DMARC for {domain}:"
                f" remove its DKIM key or SPF include from {domain}'s DNS",
                {"domain": domain, "messages": aligned},
            )
        )
    return found


def summarise(
    key: str,
    rows: Sequence[Row],
    guess: SenderGuessLike,
    label: SenderLabel | None,
    ip_info: Mapping[str, IpInfo],
) -> SenderSummary:
    """One sender's summary from its records."""
    legitimate = label.legitimate if label else None
    label_name = label.name if label else None
    messages = sum(row.count for row in rows)
    aligned = sum(row.count for row in rows if row.aligned)
    signatures: dict[tuple[str, str | None], list[int]] = {}
    for row in rows:
        # A record counts once per signature however often the receiver listed it.
        verified: dict[tuple[str, str | None], bool] = {}
        for check in row.checks:
            if check.kind == "dkim" and check.domain:
                ident = (check.domain, check.selector)
                verified[ident] = verified.get(ident, False) or check.result == "pass"
        for ident, passed in verified.items():
            counts = signatures.setdefault(ident, [0, 0])
            counts[0] += row.count
            if passed:
                counts[1] += row.count
    infos = [ip_info[row.source_ip] for row in rows if row.source_ip in ip_info]
    return SenderSummary(
        key=key,
        name=label_name or guess.name,
        guessed_name=guess.name,
        kind=guess.kind,
        via=guess.via,
        label_name=label_name,
        legitimate=legitimate,
        messages=messages,
        aligned_pass=aligned,
        pass_rate=rate(aligned, messages),
        dkim_aligned=sum(row.count for row in rows if row.dkim == "pass"),
        dkim_authenticated=sum(row.count for row in rows if row.passing("dkim")),
        spf_aligned=sum(row.count for row in rows if row.spf == "pass"),
        spf_authenticated=sum(row.count for row in rows if row.passing("spf")),
        unauthenticated=sum(row.count for row in rows if not row.authenticated),
        dkim_signatures=[
            DkimSignature(domain, selector, counts[0], counts[1])
            for (domain, selector), counts in sorted(
                signatures.items(), key=lambda item: (-item[1][0], item[0][0], item[0][1] or "")
            )
        ],
        spf_domains=_busiest((domain, row.count) for row in rows for domain in row.passing("spf")),
        envelope_domains=_busiest((row.envelope_from, row.count) for row in rows),
        header_from_domains=_busiest((row.header_from, row.count) for row in rows),
        domains=sorted({row.domain for row in rows}),
        countries=sorted({info.country for info in infos if info.country}),
        asns=sorted({info.asn for info in infos if info.asn is not None}),
        sources=len({row.source_ip for row in rows}),
        first_seen=min(row.begin for row in rows),
        last_seen=max(row.end for row in rows),
        advice=advise(rows, legitimate),
    )


def _busiest(pairs: Iterable[tuple[str | None, int]]) -> list[str]:
    """The distinct non-empty names among ``(name, messages)`` pairs, busiest first."""
    counts: Counter[str] = Counter()
    for name, messages in pairs:
        if name:
            counts[name] += messages
    return [name for name, _ in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


async def sender_inventory(
    db: AsyncSession, scope: Scope | None = None, *, identify: Identify = guess_sender
) -> list[SenderSummary]:
    """Every sender in ``scope``, busiest first."""
    rows = await load_records(db, scope or Scope())
    ip_info = await load_ip_info(db, (row.source_ip for row in rows))
    guesses = identify_rows(rows, ip_info, identify)
    by_key: dict[str, list[Row]] = defaultdict(list)
    first_guess: dict[str, SenderGuessLike] = {}
    for row in rows:
        guess = guesses[row.id]
        by_key[guess.key].append(row)
        first_guess.setdefault(guess.key, guess)
    labels = await load_labels(db, by_key)
    result = [
        summarise(key, key_rows, first_guess[key], labels.get(key), ip_info)
        for key, key_rows in by_key.items()
    ]
    return sorted(result, key=lambda item: (-item.messages, item.key))
