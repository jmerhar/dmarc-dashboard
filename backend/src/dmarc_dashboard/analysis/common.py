"""What every analysis shares: the scope, the thresholds, the rows they read, and alignment rules.

The analyses read reports through :func:`load_records` and :func:`load_policies`, which select
plain columns rather than ORM objects, so a dashboard over a few thousand records does not build
a few thousand objects with their relationships. Everything below works on those rows.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, fields
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuthResult, Domain, IpInfo, Record, Report, SenderLabel
from ..senders import SourceIdentity

#: The policy_evaluated reasons with which a receiver says the failure was not forgery.
FORWARDING_REASONS = ("forwarded", "mailing_list", "trusted_forwarder", "local_policy")

#: How many values go into one ``IN (…)``, well under SQLite's limit on bound parameters.
_CHUNK = 500


@dataclass(frozen=True)
class Scope:
    """Which reports an analysis reads.

    A report belongs to a period by its ``begin``: it is in scope when ``since <= begin <
    until``. Either bound may be None for an open end, and ``domain_ids`` None means every
    domain.
    """

    domain_ids: list[int] | None = None
    since: datetime | None = None
    until: datetime | None = None

    def conditions(self) -> list[ColumnElement[bool]]:
        """The WHERE conditions on :class:`Report` that select the reports in scope."""
        conditions: list[ColumnElement[bool]] = []
        if self.domain_ids is not None:
            conditions.append(Report.domain_id.in_(self.domain_ids))
        if self.since is not None:
            conditions.append(Report.begin >= self.since)
        if self.until is not None:
            conditions.append(Report.begin < self.until)
        return conditions


@dataclass(frozen=True)
class Thresholds:
    """The numbers the analyses judge by.

    The first six share their names and defaults with :data:`dmarc_dashboard.thresholds.THRESHOLDS`,
    whose resolved values can be passed in by name; the rest are the analyses' own. Rates with a
    float default are fractions (0.98 is 98%); ``warn_rate`` is a whole percentage, as
    dmarc-report takes it (https://github.com/jmerhar/scripts/tree/main/scripts/utility/dmarc-report).
    """

    #: The overall DMARC fail percentage at or above which an info flag is raised.
    warn_rate: int = 40
    #: The fewest failing messages a source new to the baseline needs before it is reported.
    min_messages: int = 5
    #: A day's failing volume this many times the baseline's daily mean is a spike.
    spike_factor: float = 3.0
    #: The fewest failing messages in a day that can count as a spike.
    spike_min_messages: int = 20
    #: The days before the examined day that make up the baseline.
    baseline_days: int = 14
    #: The days of traffic enforcement readiness is judged on, unless the scope says otherwise.
    readiness_days: int = 30
    #: How many failing source ranges and countries the summary lists.
    top_n: int = 10
    #: The prefix length IPv4 sources are grouped into ranges by.
    ipv4_prefix: int = 24
    #: The prefix length IPv6 sources are grouped into ranges by.
    ipv6_prefix: int = 64
    #: The share of legitimate mail that must pass aligned for a domain to be ready to enforce.
    ready_rate: float = 0.98
    #: The share above which a domain that is not ready is almost ready.
    almost_rate: float = 0.90
    #: The fewest reports from one reporter before its cadence is judged and its gaps listed.
    daily_min_reports: int = 3

    def __post_init__(self) -> None:
        """Give each field its default's type, so ``40.0`` from stored settings reads as 40."""
        defaults = type(self).__dataclass_fields__
        for name, item in defaults.items():
            object.__setattr__(self, name, type(item.default)(getattr(self, name)))

    @classmethod
    def from_overrides(cls, overrides: Mapping[str, Any] | None) -> Thresholds:
        """The defaults with ``overrides`` applied by field name.

        Names that are not thresholds are ignored, so a stored setting outlives the threshold
        it named. A value of the wrong type, or a negative one, raises :class:`ValueError`.
        """
        defaults = cls()
        values: dict[str, Any] = {}
        for item in fields(cls):
            if not overrides or item.name not in overrides:
                continue
            value = overrides[item.name]
            wanted = type(getattr(defaults, item.name))
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{item.name} must be a number, not {value!r}")
            if wanted is int and not float(value).is_integer():
                raise ValueError(f"{item.name} must be a whole number, not {value!r}")
            if value < 0:
                raise ValueError(f"{item.name} must not be negative, not {value!r}")
            values[item.name] = wanted(value)
        return cls(**values)


@dataclass(frozen=True)
class Check:
    """One SPF or DKIM result the receiver reported for a record."""

    kind: str
    domain: str
    result: str
    selector: str | None


@dataclass(frozen=True)
class Row:
    """A record with what the analyses need of its report and its authentication results."""

    id: int
    report_pk: int
    domain_id: int
    domain: str
    org_name: str
    begin: datetime
    end: datetime
    source_ip: str
    count: int
    disposition: str
    dkim: str | None
    spf: str | None
    header_from: str | None
    envelope_from: str | None
    reasons: tuple[str, ...]
    checks: tuple[Check, ...]

    @property
    def aligned(self) -> bool:
        """Whether DMARC passed: the receiver's aligned DKIM or SPF verdict is ``pass``."""
        return self.dkim == "pass" or self.spf == "pass"

    @property
    def authenticated(self) -> bool:
        """Whether any SPF or DKIM check passed, aligned or not."""
        return any(check.result == "pass" for check in self.checks)

    @property
    def from_domain(self) -> str:
        """The header-from domain, or the policy domain when the receiver did not say."""
        return self.header_from or self.domain

    def passing(self, kind: str | None = None) -> list[str]:
        """The distinct domains that passed a check of ``kind`` (any kind for None), in order."""
        found: dict[str, None] = {}
        for check in self.checks:
            if check.result == "pass" and check.domain and kind in (None, check.kind):
                found[check.domain] = None
        return list(found)


@dataclass(frozen=True)
class PolicyRow:
    """The policy one report saw, as published, with the report it came from."""

    report_pk: int
    domain_id: int
    domain: str
    org_name: str
    begin: datetime
    end: datetime
    p: str | None
    sp: str | None
    np: str | None
    pct: int | None
    adkim: str | None
    aspf: str | None

    def sort_key(self) -> tuple[datetime, str]:
        """Oldest first; reports that begin together order by their fields as dmarc-report does.

        dmarc-report sorts its policy lines numerically by begin, and ``sort`` breaks ties by
        comparing whole lines, so the last of two simultaneous reports is the one whose fields
        compare greatest. The same key keeps "latest policy" and the change history in step.
        """
        raw = "\t".join(
            [
                self.p or "none",
                self.sp or "-",
                str(self.pct if self.pct is not None else 100),
                self.adkim or "r",
                self.aspf or "r",
                self.np or "-",
                self.org_name,
            ]
        )
        return self.begin, raw

    @property
    def policy(self) -> Policy:
        """The effective policy this report saw."""
        return Policy.of(self.p, self.sp, self.np, self.pct, self.adkim, self.aspf)


@dataclass(frozen=True)
class Policy:
    """A DMARC policy with RFC 7489's defaults filled in.

    An absent ``sp`` is ``p`` and an absent ``np`` is ``sp``; reporters differ in which of them
    they echo, and comparing the effective values keeps that difference from reading as a change.
    """

    p: str
    sp: str
    np: str
    pct: int
    adkim: str
    aspf: str

    @classmethod
    def of(
        cls,
        p: str | None,
        sp: str | None = None,
        np: str | None = None,
        pct: int | None = None,
        adkim: str | None = None,
        aspf: str | None = None,
    ) -> Policy:
        """The effective policy for the published values, any of which may be absent."""
        p = p or "none"
        sp = sp or p
        return cls(
            p=p,
            sp=sp,
            np=np or sp,
            pct=100 if pct is None else pct,
            adkim=adkim or "r",
            aspf=aspf or "r",
        )

    @property
    def signature(self) -> str:
        """The policy as one line, in dmarc-report's field order."""
        return (
            f"p={self.p} sp={self.sp} np={self.np} pct={self.pct}"
            f" adkim={self.adkim} aspf={self.aspf}"
        )


class SenderGuessLike(Protocol):
    """What an identification function says about a sender."""

    @property
    def key(self) -> str:
        """A stable identifier, the key :class:`~dmarc_dashboard.models.SenderLabel` uses."""
        ...

    @property
    def name(self) -> str:
        """A name to show."""
        ...

    @property
    def kind(self) -> str:
        """What sort of sender it is; ``forwarder`` marks one that relays others' mail."""
        ...

    @property
    def via(self) -> str:
        """Which piece of evidence the guess rests on."""
        ...


class Identify(Protocol):
    """Turns what is known about a source into a sender, as :func:`guess_sender` does."""

    def __call__(self, source: SourceIdentity, /) -> SenderGuessLike:
        """The sender the source most likely is."""
        ...


@dataclass(frozen=True)
class Advice:
    """A finding with a suggestion: an English sentence, and a code with its parameters.

    The interface keys on the code, to choose how to show the advice, rather than on the wording.
    """

    code: str
    message: str
    params: dict[str, Any]


def within(name: str, domain: str) -> bool:
    """Whether ``name`` is ``domain`` or one of its subdomains."""
    return name == domain or name.endswith("." + domain)


def relaxed_aligned(auth_domain: str, header_from: str, policy_domain: str) -> bool:
    """Whether ``auth_domain`` aligns with ``header_from`` in relaxed mode, as far as is known.

    Relaxed alignment compares organizational domains, which takes the public suffix list to
    find. Without it, two names align when one is within the other, or when both are within the
    policy domain, which reporters name at or below the organizational domain.
    """
    return (
        within(auth_domain, header_from)
        or within(header_from, auth_domain)
        or (within(auth_domain, policy_domain) and within(header_from, policy_domain))
    )


def subnet_of(ip: str, ipv4_prefix: int, ipv6_prefix: int) -> str:
    """The range ``ip`` belongs to, such as ``192.0.2.0/24``; the address itself when unparsable."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = ipv4_prefix if address.version == 4 else ipv6_prefix
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def rate(part: int, whole: int) -> float | None:
    """``part`` as a fraction of ``whole``, or None when there is nothing to divide."""
    return part / whole if whole else None


def percent(part: int, whole: int) -> int:
    """``part`` as a whole percentage of ``whole``, rounded down, as dmarc-report computes it."""
    return part * 100 // whole if whole else 0


async def load_records(db: AsyncSession, scope: Scope) -> list[Row]:
    """Every record in scope, oldest report first, with its authentication results."""
    query = (
        select(
            Record.id,
            Record.report_id,
            Report.domain_id,
            Domain.name,
            Report.org_name,
            Report.begin,
            Report.end,
            Record.source_ip,
            Record.count,
            Record.disposition,
            Record.dkim,
            Record.spf,
            Record.header_from,
            Record.envelope_from,
            Record.reasons,
        )
        .join(Report, Record.report_id == Report.id)
        .join(Domain, Report.domain_id == Domain.id)
        .where(*scope.conditions())
        .order_by(Report.begin, Report.id, Record.id)
    )
    rows = (await db.execute(query)).all()
    checks: dict[int, list[Check]] = {}
    auth_query = (
        select(
            AuthResult.record_id,
            AuthResult.kind,
            AuthResult.domain,
            AuthResult.result,
            AuthResult.selector,
        )
        .join(Record, AuthResult.record_id == Record.id)
        .join(Report, Record.report_id == Report.id)
        .where(*scope.conditions())
        .order_by(AuthResult.id)
    )
    for record_id, kind, domain, result, selector in (await db.execute(auth_query)).all():
        checks.setdefault(record_id, []).append(Check(kind, domain or "", result, selector))
    return [
        Row(
            id=row[0],
            report_pk=row[1],
            domain_id=row[2],
            domain=row[3],
            org_name=row[4],
            begin=row[5],
            end=row[6],
            source_ip=row[7],
            count=row[8],
            disposition=row[9] or "none",
            dkim=row[10],
            spf=row[11],
            header_from=row[12],
            envelope_from=row[13],
            reasons=tuple(str(reason.get("type")) for reason in row[14] or ()),
            checks=tuple(checks.get(row[0], ())),
        )
        for row in rows
    ]


async def load_policies(db: AsyncSession, scope: Scope) -> list[PolicyRow]:
    """The policy every report in scope saw, in :meth:`PolicyRow.sort_key` order."""
    query = (
        select(
            Report.id,
            Report.domain_id,
            Domain.name,
            Report.org_name,
            Report.begin,
            Report.end,
            Report.p,
            Report.sp,
            Report.np,
            Report.pct,
            Report.adkim,
            Report.aspf,
        )
        .join(Domain, Report.domain_id == Domain.id)
        .where(*scope.conditions())
    )
    rows = [PolicyRow(*row) for row in (await db.execute(query)).all()]
    return sorted(rows, key=PolicyRow.sort_key)


def latest_policies(policies: Iterable[PolicyRow]) -> dict[int, PolicyRow]:
    """The latest report's policy per domain id, from rows in :meth:`PolicyRow.sort_key` order."""
    return {row.domain_id: row for row in policies}


async def load_ip_info(db: AsyncSession, ips: Iterable[str]) -> dict[str, IpInfo]:
    """What is known about each of ``ips`` that has been looked up, by address."""
    wanted = sorted(set(ips))
    found: dict[str, IpInfo] = {}
    for start in range(0, len(wanted), _CHUNK):
        chunk = wanted[start : start + _CHUNK]
        result = await db.execute(select(IpInfo).where(IpInfo.ip.in_(chunk)))
        found.update((info.ip, info) for info in result.scalars())
    return found


async def load_labels(db: AsyncSession, keys: Iterable[str]) -> dict[str, SenderLabel]:
    """The labels people gave to any of the senders ``keys``, by key."""
    wanted = sorted(set(keys))
    found: dict[str, SenderLabel] = {}
    for start in range(0, len(wanted), _CHUNK):
        chunk = wanted[start : start + _CHUNK]
        result = await db.execute(select(SenderLabel).where(SenderLabel.key.in_(chunk)))
        found.update((label.key, label) for label in result.scalars())
    return found


def identity_of(row: Row, info: IpInfo | None) -> SourceIdentity:
    """What the identification function is told about the source of ``row``.

    Only checks that passed name domains and selectors: a failing signature names whatever
    domain a forger wrote into it.
    """
    dkim_passes = [c for c in row.checks if c.kind == "dkim" and c.result == "pass" and c.domain]
    spf_domains = row.passing("spf")
    return SourceIdentity(
        ip=row.source_ip,
        ptr=info.ptr if info else None,
        ptr_confirmed=bool(info and info.ptr_confirmed),
        asn=info.asn if info else None,
        as_org=info.as_org if info else None,
        envelope_from=row.envelope_from,
        dkim_domains=tuple(dict.fromkeys(c.domain for c in dkim_passes)),
        dkim_selectors=tuple(dict.fromkeys(c.selector for c in dkim_passes if c.selector)),
        spf_domain=spf_domains[0] if spf_domains else None,
    )


def identify_rows(
    rows: Sequence[Row], ip_info: Mapping[str, IpInfo], identify: Identify
) -> dict[int, SenderGuessLike]:
    """The sender of each record, by record id; records with the same source identity ask once."""
    cache: dict[SourceIdentity, SenderGuessLike] = {}
    guesses: dict[int, SenderGuessLike] = {}
    for row in rows:
        identity = identity_of(row, ip_info.get(row.source_ip))
        if identity not in cache:
            cache[identity] = identify(identity)
        guesses[row.id] = cache[identity]
    return guesses
