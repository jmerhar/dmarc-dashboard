"""A DMARC aggregate report as the parser returns it, before anything is stored.

The shapes follow RFC 7489's aggregate report schema. Optional elements a sender left out, or
sent empty, are ``None``; values are kept as the report spells them except that domains and the
enumerated words (``pass``, ``reject``, ``r`` …) are lower-cased.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


class ReportError(ValueError):
    """A file or attachment that is not a DMARC aggregate report this application can read."""


class ReportTooLarge(ReportError):
    """A report that decompresses past the size it was allowed."""


@dataclass(frozen=True)
class AuthResult:
    """One SPF or DKIM check the receiver ran, whether or not its domain aligned."""

    #: ``"dkim"`` or ``"spf"``.
    kind: str
    #: None when the receiver had no domain to check, as for SPF on a bounce's empty sender.
    domain: str | None
    #: ``pass``, ``fail``, ``softfail``, ``neutral``, ``none``, ``temperror``, ``permerror`` …
    result: str
    #: The DKIM selector; None for SPF, or when the receiver did not say.
    selector: str | None = None
    #: The SPF identity checked, ``mfrom`` or ``helo``; None for DKIM.
    scope: str | None = None
    #: The receiver's free-text explanation, rarely sent.
    human_result: str | None = None


@dataclass(frozen=True)
class PolicyOverride:
    """Why a receiver applied a different disposition than the published policy asked for."""

    #: ``forwarded``, ``sampled_out``, ``trusted_forwarder``, ``mailing_list``, ``local_policy``,
    #: ``other``.
    type: str
    comment: str | None = None


@dataclass(frozen=True)
class Record:
    """Messages from one source address that the receiver evaluated alike."""

    source_ip: str
    count: int
    #: What the receiver did: ``none``, ``quarantine`` or ``reject``.
    disposition: str
    #: The aligned DKIM and SPF verdicts DMARC itself used: ``pass`` or ``fail``.
    dkim: str | None
    spf: str | None
    header_from: str | None
    envelope_from: str | None = None
    envelope_to: str | None = None
    reasons: tuple[PolicyOverride, ...] = ()
    auth_results: tuple[AuthResult, ...] = ()


@dataclass(frozen=True)
class PublishedPolicy:
    """The DMARC record the receiver found for the domain."""

    domain: str
    adkim: str | None = None
    aspf: str | None = None
    p: str | None = None
    sp: str | None = None
    #: The policy for non-existent subdomains (DMARCbis).
    np: str | None = None
    pct: int | None = None
    fo: str | None = None
    #: DMARCbis: ``y`` when the domain owner asked for its policy to be treated as a test.
    testing: str | None = None
    #: DMARCbis: how the receiver found the record, ``psl`` or ``treewalk``.
    discovery_method: str | None = None


@dataclass(frozen=True)
class Report:
    """One aggregate report: who sent it, the period it covers, the policy, and its records."""

    org_name: str
    org_email: str | None
    report_id: str
    begin: datetime
    end: datetime
    policy: PublishedPolicy
    records: tuple[Record, ...]
    version: str | None = None
    extra_contact_info: str | None = None
    #: Problems the reporter itself listed in ``report_metadata/error``.
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReportFile:
    """A report as it arrived (``data``, usually compressed) and its decompressed XML."""

    #: The name it arrived under, such as ``google.com!example.com!1700000000!1700086399.zip``.
    filename: str
    data: bytes
    xml: bytes = field(repr=False)
