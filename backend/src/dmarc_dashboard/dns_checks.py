"""Checks of a domain's published mail-authentication records.

Each check reads DNS through a :class:`Resolver` and returns the records it found together with
:class:`Finding` objects: plain-English observations a domain owner can act on. Nothing here
touches the database; the caller stores a :class:`DomainCheck` (it round-trips through
:meth:`DomainCheck.to_dict`), fills in the parts whose lookups failed from the one before with
:func:`carry_forward`, and compares consecutive ones with :func:`diff_checks`.

A failed lookup (a server failure or a timeout) raises :class:`DnsLookupError` instead of being
read as an empty answer, so a transient outage is never reported as a missing record.
:func:`check_domain` turns such a failure into a ``dns_lookup_failed`` finding for that check.

The organisational domain is approximated by the last two labels of a name. That is right for
``example.com`` and wrong under multi-label public suffixes such as ``co.uk``, where only the
public-suffix list gives the exact answer.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

#: How bad a finding is: something to fix, something to look at, or something to know.
type Severity = Literal["problem", "warning", "info"]

#: Sort order of severities, worst first.
SEVERITY_ORDER: dict[str, int] = {"problem": 0, "warning": 1, "info": 2}

#: The DNS-querying SPF terms a receiver evaluates before giving up (RFC 7208 section 4.6.4).
SPF_LOOKUP_LIMIT = 10
#: The lookups returning no answer a receiver tolerates before giving up (RFC 7208 section 4.6.4).
SPF_VOID_LIMIT = 2
#: Lookups after which SPF evaluation stops following includes. Well past the limit receivers
#: enforce, so the reported count stays meaningful, while a record built to fan out cannot make
#: a check issue thousands of queries.
SPF_FOLLOW_CAP = 40

#: How a check is named in the message of its ``dns_lookup_failed`` finding.
_CHECK_LABELS = {"dmarc": "DMARC", "spf": "SPF", "dkim": "DKIM", "mail": "MX, MTA-STS and TLS-RPT"}

#: DMARC policies from weakest to strongest.
_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}
_YES_NO = ("y", "n")


class DnsLookupError(Exception):
    """A DNS query failed (server failure, timeout) rather than answering that nothing exists."""


class Resolver(Protocol):
    """The DNS queries the checks need. Names that do not exist answer with an empty list."""

    async def txt(self, name: str) -> list[str]:
        """The TXT records at ``name``, each record's strings joined into one."""
        ...

    async def mx(self, name: str) -> list[str]:
        """The mail exchangers of ``name`` by preference; a null MX (RFC 7505) is ``"."``."""
        ...

    async def addresses(self, name: str) -> list[str]:
        """The IPv4 and IPv6 addresses of ``name``."""
        ...


class DnsResolver:
    """A :class:`Resolver` over dnspython's asynchronous resolver.

    NXDOMAIN and an empty answer both mean "nothing there"; every other DNS failure, a timeout
    or a SERVFAIL from every server among them, raises :class:`DnsLookupError`.
    """

    def __init__(
        self, resolver: dns.asyncresolver.Resolver | None = None, timeout: float = 5.0
    ) -> None:
        """Use ``resolver``, or the system's configured one, with ``timeout`` seconds per query."""
        self._resolver = resolver if resolver is not None else dns.asyncresolver.Resolver()
        self._resolver.lifetime = timeout

    async def _query(self, name: str, rdtype: str) -> list[Any]:
        """The records of ``rdtype`` at ``name``, empty when the name or the type is absent."""
        try:
            answer = await self._resolver.resolve(name, rdtype)
        except dns.resolver.NXDOMAIN, dns.resolver.NoAnswer:
            return []
        except dns.exception.DNSException as error:
            raise DnsLookupError(f"{rdtype} lookup of {name} failed: {error}") from error
        return list(answer)

    async def txt(self, name: str) -> list[str]:
        """The TXT records at ``name``, each record's strings joined into one."""
        records = await self._query(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", errors="replace") for r in records]

    async def mx(self, name: str) -> list[str]:
        """The mail exchangers of ``name``, most preferred first."""
        records = sorted(await self._query(name, "MX"), key=lambda r: r.preference)
        return [r.exchange.to_text(omit_final_dot=True) for r in records]

    async def addresses(self, name: str) -> list[str]:
        """The IPv4 and IPv6 addresses of ``name``."""
        v4, v6 = await asyncio.gather(self._query(name, "A"), self._query(name, "AAAA"))
        return [r.to_text() for r in (*v4, *v6)]


@dataclass
class Finding:
    """One observation about a domain's records.

    ``code`` is a stable slug the interface and the stored history key on; ``message`` is one
    sentence for the domain owner, naming the concrete value involved. ``check`` is the part of
    :func:`check_domain` that found it (``dmarc``, ``spf``, ``dkim``, ``mail``), set there and
    kept with the stored check; it is left out of the dict while unset.
    """

    code: str
    severity: Severity
    message: str
    detail: dict[str, Any] | None = None
    check: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """The finding as a JSON-ready dict."""
        data = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "detail": self.detail,
        }
        if self.check is not None:
            data["check"] = self.check
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Finding:
        """The finding :meth:`to_dict` produced."""
        return cls(
            data["code"], data["severity"], data["message"], data.get("detail"), data.get("check")
        )


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """``findings`` worst first, keeping their order within a severity."""
    return sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])


def _org_domain(name: str) -> str:
    """The organisational domain of ``name``, approximated by its last two labels."""
    return ".".join(name.lower().rstrip(".").split(".")[-2:])


def _tags(record: str) -> list[tuple[str, str]]:
    """The ``tag=value`` pairs of a semicolon-separated record, names lower-cased.

    Raises:
        ValueError: A non-empty segment has no ``=``.
    """
    pairs = []
    for segment in record.split(";"):
        if not segment.strip():
            continue
        name, sep, value = segment.partition("=")
        if not sep:
            raise ValueError(f"'{segment.strip()}' is not a tag=value pair")
        pairs.append((name.strip().lower(), value.strip()))
    return pairs


# --- DMARC -----------------------------------------------------------------------------------


class DmarcParseError(ValueError):
    """A DMARC record that receivers would discard; the message says why."""


@dataclass
class DmarcRecord:
    """A parsed DMARC record, defaults filled in where the record leaves a tag out.

    ``sp`` and ``np`` stay ``None`` when absent, because "absent" falls back to another tag and
    the checks need to tell it apart from an explicit value.
    """

    p: str
    sp: str | None = None
    np: str | None = None
    pct: int = 100
    rua: list[str] = field(default_factory=list)
    ruf: list[str] = field(default_factory=list)
    adkim: str = "r"
    aspf: str = "r"
    fo: str = "0"
    ri: int = 86400
    t: bool = False
    psd: str = "u"


def _looks_like_dmarc(record: str) -> bool:
    """Whether ``record`` opens with ``v=DMARC1``, as every DMARC record must."""
    name, _, value = record.split(";", 1)[0].partition("=")
    return name.strip().lower() == "v" and value.strip().upper() == "DMARC1"


def _policy(tag: str, value: str) -> str:
    """A DMARC policy value, lower-cased and validated."""
    policy = value.lower()
    if policy not in _POLICY_RANK:
        raise DmarcParseError(f"{tag}={value} is not none, quarantine or reject")
    return policy


def _choice(tag: str, value: str, allowed: tuple[str, ...]) -> str:
    """A single-letter DMARC value, lower-cased and validated against ``allowed``."""
    choice = value.lower()
    if choice not in allowed:
        raise DmarcParseError(f"{tag}={value} is not one of {', '.join(allowed)}")
    return choice


def _integer(tag: str, value: str, low: int, high: int | None = None) -> int:
    """A whole-number DMARC value within ``low``..``high``."""
    if not value.isdigit() or int(value) < low or (high is not None and int(value) > high):
        bounds = f"{low} to {high}" if high is not None else f"at least {low}"
        raise DmarcParseError(f"{tag}={value} is not a whole number {bounds}")
    return int(value)


def _uris(value: str) -> list[str]:
    """The comma-separated report URIs of ``rua`` or ``ruf``."""
    return [uri.strip() for uri in value.split(",") if uri.strip()]


def parse_dmarc(record: str) -> DmarcRecord:
    """Parse a DMARC record (RFC 7489, with DMARCbis's ``np``, ``t`` and ``psd``).

    Tag names and keyword values are case-insensitive and spaces around them are ignored.
    Unknown tags are skipped, as receivers skip them.

    Raises:
        DmarcParseError: ``v=DMARC1`` is not the first tag, ``p`` is missing, a tag repeats, or
            a value is not one the tag allows.
    """
    try:
        pairs = _tags(record)
    except ValueError as error:
        raise DmarcParseError(str(error)) from error
    if not pairs or not _looks_like_dmarc(record):
        raise DmarcParseError("the record does not start with v=DMARC1")
    tags: dict[str, str] = {}
    for name, value in pairs[1:]:
        if name in tags or name == "v":
            raise DmarcParseError(f"the {name} tag appears more than once")
        tags[name] = value
    if "p" not in tags:
        raise DmarcParseError("the record has no p= policy")
    parsed = DmarcRecord(p=_policy("p", tags["p"]))
    for name, value in tags.items():
        match name:
            case "sp" | "np":
                setattr(parsed, name, _policy(name, value))
            case "pct":
                parsed.pct = _integer(name, value, 0, 100)
            case "ri":
                parsed.ri = _integer(name, value, 1)
            case "rua" | "ruf":
                setattr(parsed, name, _uris(value))
            case "adkim" | "aspf":
                setattr(parsed, name, _choice(name, value, ("r", "s")))
            case "t":
                parsed.t = _choice(name, value, _YES_NO) == "y"
            case "psd":
                parsed.psd = _choice(name, value, ("y", "n", "u"))
            case "fo":
                parsed.fo = value
    return parsed


def _mailto_domain(uri: str) -> str | None:
    """The domain of a ``mailto:`` report address, without any ``!size`` limit; else ``None``."""
    scheme, sep, rest = uri.partition(":")
    if not sep or scheme.strip().lower() != "mailto":
        return None
    address = rest.split("!", 1)[0].strip()
    _, at, domain = address.rpartition("@")
    return domain.lower().rstrip(".") if at and domain else None


@dataclass
class DmarcResult:
    """What :func:`check_dmarc` found.

    ``record`` is the DMARC record that applies to the domain, and ``inherited_from`` the
    domain it was published for when that is a parent rather than the domain itself.
    """

    record: str | None
    findings: list[Finding]
    inherited_from: str | None = None


def _dmarc_records(texts: list[str]) -> list[str]:
    """The TXT records among ``texts`` that are DMARC records."""
    return [text for text in texts if _looks_like_dmarc(text)]


async def _authorised(domain: str, report_domain: str, resolver: Resolver) -> bool:
    """Whether ``report_domain`` publishes that it accepts DMARC reports about ``domain``."""
    texts = await resolver.txt(f"{domain}._report._dmarc.{report_domain}")
    return bool(_dmarc_records(texts))


async def _inherited_dmarc(domain: str, resolver: Resolver) -> DmarcResult | None:
    """The DMARC record of the nearest parent of ``domain``, if one publishes it.

    Parents are tried label by label down to a two-label name; receivers use the
    organisational domain's record for a subdomain that publishes none.
    """
    labels = domain.split(".")
    for start in range(1, len(labels) - 1):
        parent = ".".join(labels[start:])
        records = _dmarc_records(await resolver.txt(f"_dmarc.{parent}"))
        if len(records) != 1:
            continue
        try:
            parsed = parse_dmarc(records[0])
        except DmarcParseError:
            continue
        effective = parsed.sp or parsed.p
        findings = [
            Finding(
                "dmarc_inherited",
                "info",
                f"{domain} publishes no DMARC record of its own, so receivers apply the record "
                f"of {parent}, which sets the policy for subdomains to {effective}.",
                {"parent": parent, "policy": effective},
            )
        ]
        if effective == "none":
            findings.append(
                Finding(
                    "dmarc_policy_none",
                    "warning",
                    f"The DMARC policy {domain} inherits from {parent} is none, which only "
                    "monitors: mail failing authentication is still delivered.",
                    {"policy": "none"},
                )
            )
        return DmarcResult(records[0], findings, inherited_from=parent)
    return None


def _policy_findings(domain: str, parsed: DmarcRecord) -> list[Finding]:
    """The findings about the policy tags of ``domain``'s parsed DMARC record."""
    findings = []
    if parsed.p == "none":
        findings.append(
            Finding(
                "dmarc_policy_none",
                "warning",
                "The DMARC policy is p=none, which only monitors: mail failing authentication "
                "is still delivered.",
                {"policy": "none"},
            )
        )
    elif parsed.pct < 100:
        findings.append(
            Finding(
                "dmarc_pct_partial",
                "warning",
                f"pct={parsed.pct} applies the {parsed.p} policy to only {parsed.pct}% of failing "
                "mail; the rest is treated as if the policy were one step weaker.",
                {"pct": parsed.pct},
            )
        )
    if parsed.sp is not None and _POLICY_RANK[parsed.sp] < _POLICY_RANK[parsed.p]:
        findings.append(
            Finding(
                "dmarc_sp_weaker",
                "warning",
                f"Subdomains get sp={parsed.sp}, weaker than the domain's own p={parsed.p}, so "
                "mail forged from a subdomain is treated more leniently.",
                {"p": parsed.p, "sp": parsed.sp},
            )
        )
    fallback = parsed.sp or parsed.p
    if parsed.np is None and fallback != "reject":
        findings.append(
            Finding(
                "dmarc_np_missing",
                "info",
                f"Mail from subdomains that do not exist falls back to the {fallback} policy; "
                "np=reject would reject it outright.",
                {"fallback": fallback},
            )
        )
    elif parsed.np is not None and _POLICY_RANK[parsed.np] < _POLICY_RANK[fallback]:
        findings.append(
            Finding(
                "dmarc_np_weaker",
                "info",
                f"Mail from subdomains that do not exist gets np={parsed.np}, weaker than the "
                f"{fallback} policy for subdomains that do.",
                {"np": parsed.np, "fallback": fallback},
            )
        )
    if parsed.t:
        findings.append(
            Finding(
                "dmarc_testing",
                "warning",
                "The record is in testing mode (t=y), so receivers apply a policy one step "
                f"weaker than {parsed.p}.",
            )
        )
    strict = [tag for tag in ("adkim", "aspf") if getattr(parsed, tag) == "s"]
    if strict:
        findings.append(
            Finding(
                "dmarc_strict_alignment",
                "info",
                f"Strict alignment ({', '.join(f'{tag}=s' for tag in strict)}) fails mail "
                f"authenticated by a subdomain of {domain} rather than {domain} itself.",
                {"strict": strict},
            )
        )
    return findings


async def _report_findings(domain: str, parsed: DmarcRecord, resolver: Resolver) -> list[Finding]:
    """The findings about where ``domain``'s DMARC aggregate reports go."""
    if not parsed.rua:
        return [
            Finding(
                "dmarc_no_rua",
                "problem",
                "The DMARC record has no rua= address, so no aggregate reports will arrive.",
            )
        ]
    own = _org_domain(domain)
    external = sorted(
        {
            report_domain
            for report_domain in map(_mailto_domain, parsed.rua)
            if report_domain is not None and _org_domain(report_domain) != own
        }
    )
    granted = await asyncio.gather(*(_authorised(domain, ext, resolver) for ext in external))
    return [
        Finding(
            "dmarc_rua_unauthorised",
            "problem",
            f"Reports go to {ext}, which does not publish {domain}._report._dmarc.{ext}, so "
            "receivers will drop the reports addressed there.",
            {"report_domain": ext, "authorisation_record": f"{domain}._report._dmarc.{ext}"},
        )
        for ext, ok in zip(external, granted, strict=True)
        if not ok
    ]


async def check_dmarc(domain: str, resolver: Resolver) -> DmarcResult:
    """Check the DMARC record at ``_dmarc.<domain>``.

    A domain without a record of its own is checked against its parents (see
    :func:`_inherited_dmarc`) before being reported as missing.
    """
    texts = await resolver.txt(f"_dmarc.{domain}")
    records = _dmarc_records(texts)
    if len(records) > 1:
        return DmarcResult(
            records[0],
            [
                Finding(
                    "dmarc_multiple",
                    "problem",
                    f"_dmarc.{domain} has {len(records)} DMARC records; receivers ignore them "
                    "all and act as if there were none.",
                    {"records": records},
                )
            ],
        )
    if not records and texts:
        return DmarcResult(
            texts[0],
            [
                Finding(
                    "dmarc_syntax_error",
                    "problem",
                    f"The TXT record at _dmarc.{domain} does not start with v=DMARC1, so "
                    "receivers ignore it.",
                    {"error": "the record does not start with v=DMARC1"},
                )
            ],
        )
    if not records:
        inherited = await _inherited_dmarc(domain, resolver)
        if inherited is not None:
            return inherited
        return DmarcResult(
            None,
            [
                Finding(
                    "dmarc_missing",
                    "problem",
                    f"{domain} publishes no DMARC record at _dmarc.{domain}, so receivers have "
                    "no policy for mail that fails authentication and send no reports.",
                )
            ],
        )
    record = records[0]
    try:
        parsed = parse_dmarc(record)
    except DmarcParseError as error:
        return DmarcResult(
            record,
            [
                Finding(
                    "dmarc_syntax_error",
                    "problem",
                    f"The DMARC record is invalid ({error}), so receivers ignore it.",
                    {"error": str(error)},
                )
            ],
        )
    findings = _policy_findings(domain, parsed)
    findings += await _report_findings(domain, parsed, resolver)
    return DmarcResult(record, findings)


# --- SPF -------------------------------------------------------------------------------------


@dataclass
class SpfResult:
    """What :func:`check_spf` found: the record and the lookups evaluating it takes.

    The counts are ``None`` when there is no single record to evaluate.
    """

    record: str | None
    findings: list[Finding]
    lookups: int | None = None
    void_lookups: int | None = None


def _spf_records(texts: list[str]) -> list[str]:
    """The TXT records among ``texts`` that are SPF records."""
    return [text for text in texts if text.split(maxsplit=1)[:1] == ["v=spf1"]]


def _target(value: str, domain: str) -> str:
    """The domain an ``a`` or ``mx`` mechanism queries, without its CIDR suffix."""
    target = value.split("/", 1)[0]
    return target or domain


class _SpfWalk:
    """The state of evaluating one SPF record and every record it pulls in."""

    def __init__(self, resolver: Resolver) -> None:
        """Start a walk with no lookups counted."""
        self.resolver = resolver
        self.lookups = 0
        self.void = 0
        self.findings: list[Finding] = []
        self.saw_ptr = False

    def add(self, code: str, severity: Severity, message: str, **detail: Any) -> None:
        """Record a finding."""
        self.findings.append(Finding(code, severity, message, detail or None))

    async def _void_check(self, query: Callable[[], Awaitable[list[str]]]) -> list[str]:
        """Run a lookup, counting it as void when it answers nothing."""
        answer = await query()
        if not answer:
            self.void += 1
        return answer

    async def follow(self, domain: str, chain: tuple[str, ...], how: str) -> str | None:
        """Fetch the SPF record of ``domain`` that an include or redirect points to.

        Returns the record, or ``None`` after recording why it cannot be followed.
        """
        if domain in chain:
            self.add(
                "spf_include_loop",
                "problem",
                f"The SPF {how} of {domain} loops back to a record already being evaluated "
                f"({' -> '.join((*chain, domain))}), which is a permanent error.",
                chain=[*chain, domain],
            )
            return None
        records = _spf_records(await self._void_check(lambda: self.resolver.txt(domain)))
        if len(records) != 1:
            state = "no SPF record" if not records else f"{len(records)} SPF records"
            self.add(
                "spf_include_broken",
                "problem",
                f"The SPF record points to {domain} with {how}, but {domain} has {state}, "
                "which is a permanent error.",
                domain=domain,
            )
            return None
        return records[0]

    async def evaluate(self, domain: str, record: str, chain: tuple[str, ...], top: bool) -> None:
        """Walk ``record`` (published for ``domain``), counting lookups and following includes.

        ``top`` marks the record whose ``all`` decides the result: the domain's own, or the one
        it redirects to.
        """
        chain = (*chain, domain)
        terms = record.split()[1:]
        has_all = False
        redirect: str | None = None
        includes: list[str] = []
        for term in terms:
            lower = term.lower()
            name, sep, value = lower.partition("=")
            if sep and ":" not in name and "/" not in name:
                if name == "redirect":
                    redirect = value
                continue
            qualifier = lower[0] if lower[0] in "+-~?" else "+"
            mechanism = lower.lstrip("+-~?")
            kind, _, argument = mechanism.partition(":")
            kind, slash, cidr = kind.partition("/")
            argument = argument or (slash + cidr if slash else "")
            match kind:
                case "all":
                    has_all = True
                    if top:
                        self._all_finding(qualifier)
                case "ip4" | "ip6":
                    pass
                case "include":
                    self.lookups += 1
                    includes.append(argument)
                case "a" | "mx" | "exists" | "ptr":
                    self.lookups += 1
                    await self._lookup_mechanism(kind, argument, domain)
                case _:
                    self.add(
                        "spf_syntax_error",
                        "problem",
                        f"The SPF record of {domain} contains '{term}', which is not an SPF "
                        "mechanism, so receivers treat the record as a permanent error.",
                        term=term,
                        domain=domain,
                    )
        for target in includes:
            await self._descend(target, chain, "include", top=False)
        if redirect is not None and not has_all:
            self.lookups += 1
            await self._descend(redirect, chain, "redirect", top=top)
        elif top and not has_all:
            self.add(
                "spf_no_all",
                "warning",
                f"The SPF record of {domain} ends without an 'all' mechanism or a redirect, so "
                "mail from servers it does not list gets a neutral result.",
            )

    async def _descend(self, target: str, chain: tuple[str, ...], how: str, top: bool) -> None:
        """Evaluate the record an include or redirect names, unless it cannot be resolved."""
        if "%" in target or self.lookups > SPF_FOLLOW_CAP:
            return
        record = await self.follow(target, chain, how)
        if record is not None:
            await self.evaluate(target, record, chain, top)

    async def _lookup_mechanism(self, kind: str, argument: str, domain: str) -> None:
        """Count the void lookups of an ``a``, ``mx``, ``exists`` or ``ptr`` mechanism."""
        if kind == "ptr":
            self.saw_ptr = True
            return
        target = _target(argument, domain)
        if "%" in target:
            return
        if kind == "mx":
            await self._void_check(lambda: self.resolver.mx(target))
        else:
            await self._void_check(lambda: self.resolver.addresses(target))

    def _all_finding(self, qualifier: str) -> None:
        """Record what the qualifier of the deciding ``all`` means."""
        match qualifier:
            case "+":
                self.add(
                    "spf_pass_all",
                    "problem",
                    "The SPF record ends in +all, which authorises every server on the "
                    "internet to send mail as this domain.",
                )
            case "?":
                self.add(
                    "spf_neutral_all",
                    "warning",
                    "The SPF record ends in ?all, which gives mail from unlisted servers a "
                    "neutral result instead of failing it.",
                )
            case "~":
                self.add(
                    "spf_softfail_all",
                    "info",
                    "The SPF record ends in ~all, which marks mail from unlisted servers as "
                    "suspicious; -all fails it outright.",
                )


async def check_spf(domain: str, resolver: Resolver) -> SpfResult:
    """Check the SPF record of ``domain``, evaluating everything it includes.

    Counts the DNS-querying terms (``include``, ``a``, ``mx``, ``ptr``, ``exists`` and
    ``redirect``) and the void lookups among them, against RFC 7208's limits. Terms built from
    macros (``%{...}``) are counted but not expanded, since their target depends on the
    message. The addresses of each MX host are not looked up, so their void answers are not
    counted.
    """
    records = _spf_records(await resolver.txt(domain))
    if not records:
        return SpfResult(
            None,
            [
                Finding(
                    "spf_missing",
                    "problem",
                    f"{domain} publishes no SPF record, so receivers cannot tell which servers "
                    "may send its mail.",
                )
            ],
        )
    if len(records) > 1:
        return SpfResult(
            records[0],
            [
                Finding(
                    "spf_multiple",
                    "problem",
                    f"{domain} publishes {len(records)} SPF records; receivers treat that as a "
                    "permanent error and SPF fails for all its mail.",
                    {"records": records},
                )
            ],
        )
    walk = _SpfWalk(resolver)
    await walk.evaluate(domain, records[0], (), top=True)
    detail = {"lookups": walk.lookups, "void_lookups": walk.void}
    if walk.lookups > SPF_LOOKUP_LIMIT:
        walk.add(
            "spf_too_many_lookups",
            "problem",
            f"SPF needs {walk.lookups} DNS lookups; receivers stop at {SPF_LOOKUP_LIMIT} and "
            "treat the record as a permanent error.",
            **detail,
        )
    if walk.void > SPF_VOID_LIMIT:
        walk.add(
            "spf_too_many_void_lookups",
            "problem",
            f"SPF makes {walk.void} lookups that return nothing; receivers stop at "
            f"{SPF_VOID_LIMIT} and treat the record as a permanent error.",
            **detail,
        )
    if walk.saw_ptr:
        walk.add(
            "spf_ptr",
            "warning",
            "The SPF record uses the ptr mechanism, which is deprecated, slow, and ignored by "
            "some receivers.",
        )
    return SpfResult(records[0], walk.findings, walk.lookups, walk.void)


# --- DKIM ------------------------------------------------------------------------------------


@dataclass
class DkimResult:
    """What :func:`check_dkim` found: each selector's key record, ``None`` where absent."""

    records: dict[str, str | None]
    findings: list[Finding]


def _dkim_key_kind(record: str | None) -> str:
    """What one selector's record holds, in a few words: ``a 2048-bit RSA key``, ``no record``.

    For a message about a key that changed; the record itself is a long base64 string that
    would make it unreadable.
    """
    if record is None:
        return "no record"
    try:
        tags = dict(_tags(record))
    except ValueError:
        tags = {}
    if "p" not in tags:
        return "a record without a key"
    key = "".join(tags["p"].split())
    if not key:
        return "a revoked key"
    algorithm = tags.get("k", "rsa").lower()
    if algorithm == "ed25519":
        return "an Ed25519 key"
    if algorithm != "rsa":
        return f"a key of type k={algorithm[:20]}"
    try:
        public_key = load_der_public_key(base64.b64decode(key, validate=True))
    except binascii.Error, ValueError, UnsupportedAlgorithm:
        public_key = None
    if not isinstance(public_key, rsa.RSAPublicKey):
        return "an invalid RSA key"
    return f"a {public_key.key_size}-bit RSA key"


def _dkim_change_message(selector: str, old: str | None, new: str | None) -> str:
    """A short sentence saying how a selector's key changed, naming the keys but not the records."""
    before, after = _dkim_key_kind(old), _dkim_key_kind(new)
    if before == after:
        return f"The key of DKIM selector {selector} was replaced with another: {after}."
    return f"The key of DKIM selector {selector} changed from {before} to {after}."


def _dkim_key_finding(selector: str, name: str, record: str) -> Finding | None:
    """The finding about the key in one selector's record, or ``None`` when it is sound."""
    try:
        tags = dict(_tags(record))
    except ValueError:
        tags = {}
    if "p" not in tags:
        return Finding(
            "dkim_syntax_error",
            "warning",
            f"The TXT record at {name} has no p= public key, so signatures by selector "
            f"{selector} cannot be verified.",
            {"selector": selector},
        )
    key = "".join(tags["p"].split())
    if not key:
        return Finding(
            "dkim_revoked",
            "info",
            f"Selector {selector} is revoked (empty p=), so mail it signs fails DKIM.",
            {"selector": selector},
        )
    algorithm = tags.get("k", "rsa").lower()
    if algorithm == "ed25519":
        return None
    if algorithm != "rsa":
        return Finding(
            "dkim_key_type_unknown",
            "warning",
            f"Selector {selector} declares key type k={algorithm}, which receivers do not support.",
            {"selector": selector, "k": algorithm},
        )
    try:
        public_key = load_der_public_key(base64.b64decode(key, validate=True))
    except binascii.Error, ValueError, UnsupportedAlgorithm:
        public_key = None
    if not isinstance(public_key, rsa.RSAPublicKey):
        return Finding(
            "dkim_key_invalid",
            "problem",
            f"The public key of selector {selector} is not a valid RSA key, so its signatures "
            "cannot be verified.",
            {"selector": selector},
        )
    bits = public_key.key_size
    if bits < 1024:
        return Finding(
            "dkim_key_weak",
            "problem",
            f"Selector {selector} uses a {bits}-bit RSA key; receivers reject keys under "
            "1024 bits and treat the signature as failing.",
            {"selector": selector, "bits": bits},
        )
    if bits < 2048:
        return Finding(
            "dkim_key_short",
            "warning",
            f"Selector {selector} uses a {bits}-bit RSA key; 2048 bits is the recommended minimum.",
            {"selector": selector, "bits": bits},
        )
    return None


async def check_dkim(domain: str, selectors: Iterable[str], resolver: Resolver) -> DkimResult:
    """Check the key published for each of ``selectors`` at ``<selector>._domainkey.<domain>``.

    The selectors are the ones that signed mail in recent reports, so one that is missing has
    stopped being published while mail may still carry it.
    """
    selectors = sorted(set(selectors))
    names = [f"{selector}._domainkey.{domain}" for selector in selectors]
    answers = await asyncio.gather(*(resolver.txt(name) for name in names))
    records: dict[str, str | None] = {}
    findings: list[Finding] = []
    for selector, name, texts in zip(selectors, names, answers, strict=True):
        records[selector] = texts[0] if texts else None
        if not texts:
            findings.append(
                Finding(
                    "dkim_missing",
                    "warning",
                    f"Selector {selector} signed mail recently but is no longer published at "
                    f"{name}, so mail it signs fails DKIM.",
                    {"selector": selector},
                )
            )
            continue
        finding = _dkim_key_finding(selector, name, texts[0])
        if finding is not None:
            findings.append(finding)
    return DkimResult(records, findings)


# --- MX, MTA-STS, TLS-RPT --------------------------------------------------------------------


@dataclass
class MailExtrasResult:
    """What :func:`check_mail_extras` found."""

    mx: list[str]
    mta_sts: str | None
    tls_rpt: str | None
    findings: list[Finding]


def _first_with(texts: list[str], prefix: str) -> str | None:
    """The first of ``texts`` that opens with the version tag ``prefix``, case-insensitively."""
    for text in texts:
        if text.replace(" ", "").lower().startswith(prefix.lower()):
            return text
    return None


async def check_mail_extras(domain: str, resolver: Resolver) -> MailExtrasResult:
    """Check the MX records, MTA-STS and TLS-RPT of ``domain``.

    A domain that receives no mail (no MX, or a null MX) is expected to state that it sends
    none either, with ``v=spf1 -all``.
    """
    mx, own_txt, sts_txt, rpt_txt = await asyncio.gather(
        resolver.mx(domain),
        resolver.txt(domain),
        resolver.txt(f"_mta-sts.{domain}"),
        resolver.txt(f"_smtp._tls.{domain}"),
    )
    findings: list[Finding] = []
    if not [host for host in mx if host != "."]:
        findings.append(
            Finding(
                "mx_missing",
                "info",
                f"{domain} has no MX record, so it receives no mail.",
            )
        )
        spf = _spf_records(own_txt)
        if [" ".join(record.lower().split()) for record in spf] != ["v=spf1 -all"]:
            findings.append(
                Finding(
                    "no_mail_spf_not_strict",
                    "info",
                    f"{domain} receives no mail; if it sends none either, publish "
                    "'v=spf1 -all' and a DMARC policy of p=reject so nobody can send as it.",
                )
            )
    mta_sts = _first_with(sts_txt, "v=STSv1")
    if mta_sts is None:
        findings.append(
            Finding(
                "mta_sts_missing",
                "info",
                f"{domain} publishes no MTA-STS record at _mta-sts.{domain}, so senders may "
                "deliver to it without verified TLS.",
            )
        )
    tls_rpt = _first_with(rpt_txt, "v=TLSRPTv1")
    if tls_rpt is None:
        findings.append(
            Finding(
                "tls_rpt_missing",
                "info",
                f"{domain} publishes no TLS-RPT record at _smtp._tls.{domain}, so it gets no "
                "reports of failed TLS connections.",
            )
        )
    return MailExtrasResult(mx, mta_sts, tls_rpt, findings)


# --- Whole domain ----------------------------------------------------------------------------


@dataclass
class DomainCheck:
    """Everything one run of :func:`check_domain` found, storable as JSON.

    ``failed_checks`` names the checks (``dmarc``, ``spf``, ``dkim``, ``mail``) whose lookups
    failed. Their record fields are empty for that reason, not because nothing is published,
    unless :func:`carry_forward` filled them in from an earlier check: ``carried`` maps each
    check it filled in to when that earlier check ran (ISO 8601), so the records and findings
    shown for it are from then.
    """

    domain: str
    dmarc_record: str | None = None
    dmarc_inherited_from: str | None = None
    spf_record: str | None = None
    spf_lookups: int | None = None
    dkim: dict[str, str | None] = field(default_factory=dict)
    mx: list[str] = field(default_factory=list)
    mta_sts: str | None = None
    tls_rpt: str | None = None
    findings: list[Finding] = field(default_factory=list)
    failed_checks: list[str] = field(default_factory=list)
    carried: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """The check as a JSON-ready dict."""
        return {
            "domain": self.domain,
            "dmarc_record": self.dmarc_record,
            "dmarc_inherited_from": self.dmarc_inherited_from,
            "spf_record": self.spf_record,
            "spf_lookups": self.spf_lookups,
            "dkim": dict(self.dkim),
            "mx": list(self.mx),
            "mta_sts": self.mta_sts,
            "tls_rpt": self.tls_rpt,
            "findings": [finding.to_dict() for finding in self.findings],
            "failed_checks": list(self.failed_checks),
            "carried": dict(self.carried),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DomainCheck:
        """The check :meth:`to_dict` produced; keys it lacks take their defaults."""
        return cls(
            domain=data["domain"],
            dmarc_record=data.get("dmarc_record"),
            dmarc_inherited_from=data.get("dmarc_inherited_from"),
            spf_record=data.get("spf_record"),
            spf_lookups=data.get("spf_lookups"),
            dkim=dict(data.get("dkim") or {}),
            mx=list(data.get("mx") or []),
            mta_sts=data.get("mta_sts"),
            tls_rpt=data.get("tls_rpt"),
            findings=[Finding.from_dict(f) for f in data.get("findings") or []],
            failed_checks=list(data.get("failed_checks") or []),
            carried=dict(data.get("carried") or {}),
        )


async def _guarded[T](name: str, check: Awaitable[T]) -> T | Finding:
    """The result of ``check``, or a ``dns_lookup_failed`` finding if one of its lookups failed."""
    try:
        return await check
    except DnsLookupError as error:
        return Finding(
            "dns_lookup_failed",
            "warning",
            f"The {_CHECK_LABELS[name]} check could not finish because a DNS lookup failed "
            f"({error}); it will be retried on the next check.",
            {"check": name, "error": str(error)},
        )


async def check_domain(domain: str, selectors: Iterable[str], resolver: Resolver) -> DomainCheck:
    """Run every check on ``domain`` concurrently and gather the records and findings.

    ``selectors`` are the DKIM selectors seen in its recent reports.
    """
    domain = domain.lower().rstrip(".")
    dmarc, spf, dkim, mail = await asyncio.gather(
        _guarded("dmarc", check_dmarc(domain, resolver)),
        _guarded("spf", check_spf(domain, resolver)),
        _guarded("dkim", check_dkim(domain, selectors, resolver)),
        _guarded("mail", check_mail_extras(domain, resolver)),
    )
    result = DomainCheck(domain)
    findings: list[Finding] = []
    for name, outcome in (("dmarc", dmarc), ("spf", spf), ("dkim", dkim), ("mail", mail)):
        found = [outcome] if isinstance(outcome, Finding) else outcome.findings
        if isinstance(outcome, Finding):
            result.failed_checks.append(name)
        for finding in found:
            finding.check = name
        findings += found
    if isinstance(dmarc, DmarcResult):
        result.dmarc_record = dmarc.record
        result.dmarc_inherited_from = dmarc.inherited_from
    if isinstance(spf, SpfResult):
        result.spf_record = spf.record
        result.spf_lookups = spf.lookups
    if isinstance(dkim, DkimResult):
        result.dkim = dkim.records
    if isinstance(mail, MailExtrasResult):
        result.mx = mail.mx
        result.mta_sts = mail.mta_sts
        result.tls_rpt = mail.tls_rpt
    result.findings = sort_findings(findings)
    return result


#: The record fields each part of :func:`check_domain` fills in.
_PART_FIELDS = {
    "dmarc": ("dmarc_record", "dmarc_inherited_from"),
    "spf": ("spf_record", "spf_lookups"),
    "dkim": ("dkim",),
    "mail": ("mx", "mta_sts", "tls_rpt"),
}


def _part_of(finding: Finding) -> str:
    """The part of :func:`check_domain` a finding came from.

    Findings stored before they carried their part are told by their code.
    """
    if finding.check is not None:
        return finding.check
    for part in ("dmarc", "spf", "dkim"):
        if finding.code.startswith(f"{part}_"):
            return part
    return "mail"


def _usable_parts(check: DomainCheck) -> set[str]:
    """The parts whose records ``check`` holds: those that succeeded, or were carried forward."""
    return {part for part in _PART_FIELDS if part not in check.failed_checks} | set(check.carried)


def carry_forward(
    current: DomainCheck, previous: DomainCheck | Mapping[str, Any] | None, previous_at: str
) -> DomainCheck:
    """Fill in each part ``current`` failed with that part's records and findings from before.

    A lookup that fails for an outage says nothing about what is published, so the records and
    findings of the last check in which the part succeeded still stand: ``previous``, which ran
    at ``previous_at`` (ISO 8601), holds them either because the part succeeded then or because
    it was carried into it in turn. The part stays in ``failed_checks``, with its
    ``dns_lookup_failed`` finding, and ``carried`` says when its records are from. A part with
    nothing to carry is left empty.
    """
    if previous is None:
        return current
    if not isinstance(previous, DomainCheck):
        previous = DomainCheck.from_dict(previous)
    usable = _usable_parts(previous)
    findings = list(current.findings)
    for part in current.failed_checks:
        if part not in usable:
            continue
        for name in _PART_FIELDS[part]:
            setattr(current, name, getattr(previous, name))
        findings += [
            finding
            for finding in previous.findings
            if finding.code != "dns_lookup_failed" and _part_of(finding) == part
        ]
        current.carried[part] = previous.carried.get(part, previous_at)
    current.findings = sort_findings(findings)
    return current


def _effective_policy(record: str | None) -> str:
    """The DMARC policy receivers apply under ``record``; none when it is absent or invalid."""
    if record is None:
        return "none"
    try:
        return parse_dmarc(record).p
    except DmarcParseError:
        return "none"


def _shown(record: str | None) -> str:
    """A record for a message: quoted, or "nothing" when absent."""
    return f"'{record}'" if record is not None else "nothing"


def diff_checks(
    previous: DomainCheck | Mapping[str, Any] | None, current: DomainCheck
) -> list[Finding]:
    """The findings about records that changed between two checks of the same domain.

    Changes are informational, except a DMARC policy that got weaker (a removed or invalid
    record counts as none), which is a problem. A part that failed in ``current`` is not
    compared. One that failed in ``previous`` is compared with the records
    :func:`carry_forward` kept for it there, which are those of the last check in which it
    succeeded, so a change made during an outage is still reported once the lookups work again.
    """
    if previous is None:
        return []
    if not isinstance(previous, DomainCheck):
        previous = DomainCheck.from_dict(previous)
    skipped = set(current.failed_checks) | (set(_PART_FIELDS) - _usable_parts(previous))
    findings: list[Finding] = []
    old, new = previous.dmarc_record, current.dmarc_record
    if "dmarc" not in skipped and old != new:
        before, after = _effective_policy(old), _effective_policy(new)
        detail = {"previous": old, "current": new}
        if _POLICY_RANK[after] < _POLICY_RANK[before]:
            findings.append(
                Finding(
                    "dmarc_policy_weakened",
                    "problem",
                    f"The DMARC policy weakened from {before} to {after}: the record changed "
                    f"from {_shown(old)} to {_shown(new)}.",
                    {**detail, "previous_policy": before, "current_policy": after},
                )
            )
        else:
            findings.append(
                Finding(
                    "dmarc_changed",
                    "info",
                    f"The DMARC record changed from {_shown(old)} to {_shown(new)}.",
                    detail,
                )
            )
    old, new = previous.spf_record, current.spf_record
    if "spf" not in skipped and old != new:
        findings.append(
            Finding(
                "spf_changed",
                "info",
                f"The SPF record changed from {_shown(old)} to {_shown(new)}.",
                {"previous": old, "current": new},
            )
        )
    if "dkim" not in skipped:
        for selector in sorted(previous.dkim.keys() & current.dkim.keys()):
            old, new = previous.dkim[selector], current.dkim[selector]
            if old != new:
                findings.append(
                    Finding(
                        "dkim_selector_changed",
                        "info",
                        _dkim_change_message(selector, old, new),
                        {"selector": selector, "previous": old, "current": new},
                    )
                )
    return findings
