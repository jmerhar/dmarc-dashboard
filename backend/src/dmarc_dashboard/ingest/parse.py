"""Reading the XML of a DMARC aggregate report into a :class:`Report`.

Elements are matched on their local names, so a DMARCbis report whose root and children carry the
``urn:ietf:params:xml:ns:dmarc-2.0`` namespace reads the same as an RFC 7489 report without one.
The parser is lenient about what senders leave out or send empty, and strict about what it cannot
make sense of: a missing identifier, a malformed number or address raises :class:`ReportError`, so
a corrupt report is seen rather than half-stored.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from datetime import UTC, datetime
from xml.etree.ElementTree import Element, ParseError

import defusedxml
import defusedxml.ElementTree

from dmarc_dashboard.ingest.types import (
    AuthResult,
    PolicyOverride,
    PublishedPolicy,
    Record,
    Report,
    ReportError,
)

_BOM = b"\xef\xbb\xbf"

#: The most records a report may hold. A receiver sends one record per source address and
#: verdict for one day, so even a busy domain's reports hold a few hundred; a report past this is
#: refused rather than stored.
MAX_RECORDS = 20_000
#: The longest a domain name may be, in bytes of its ASCII form (RFC 1035).
MAX_DOMAIN_LENGTH = 253


def parse_report(xml: bytes) -> Report:
    """Parse one aggregate report.

    :param xml: the report's XML, decompressed.
    :raises ReportError: when the document is not well-formed XML, uses entities or external
        references, is not an aggregate report, holds more than :data:`MAX_RECORDS` records, or
        holds a value that cannot be read.
    """
    root = _parse_xml(xml)
    if _local(root.tag) != "feedback":
        raise ReportError(f"not a DMARC aggregate report: root element is <{_local(root.tag)}>")
    records = list(_children(root, "record"))
    if len(records) > MAX_RECORDS:
        raise ReportError(f"holds {len(records)} records, more than the {MAX_RECORDS} accepted")

    metadata = _required_child(root, "report_metadata")
    date_range = _required_child(metadata, "date_range")
    begin = _timestamp(date_range, "begin")
    end = _timestamp(date_range, "end")
    if end < begin:
        raise ReportError("date_range ends before it begins")

    return Report(
        org_name=_required_text(metadata, "org_name"),
        org_email=_text(metadata, "email"),
        report_id=_required_text(metadata, "report_id"),
        begin=begin,
        end=end,
        policy=_policy(_required_child(root, "policy_published")),
        records=tuple(_record(element) for element in records),
        version=_text(root, "version"),
        extra_contact_info=_text(metadata, "extra_contact_info"),
        errors=tuple(
            text for element in _children(metadata, "error") if (text := _strip(element.text))
        ),
    )


def _parse_xml(xml: bytes) -> Element:
    """Parse ``xml`` safely, tolerating a UTF-8 byte order mark and leading whitespace.

    Entity declarations and external references are refused, which is what stops entity-expansion
    bombs and reads of local files; a report never needs either.
    """
    if xml.startswith(_BOM):
        xml = xml[len(_BOM) :]
    try:
        return defusedxml.ElementTree.fromstring(xml.lstrip())
    except defusedxml.DefusedXmlException as error:
        raise ReportError(f"refused unsafe XML: {type(error).__name__}") from error
    except ParseError as error:
        raise ReportError(f"not well-formed XML: {error}") from error


def _policy(element: Element) -> PublishedPolicy:
    """The ``policy_published`` element."""
    return PublishedPolicy(
        domain=_policy_domain(_required_text(element, "domain")),
        adkim=_word(element, "adkim"),
        aspf=_word(element, "aspf"),
        p=_word(element, "p"),
        sp=_word(element, "sp"),
        np=_word(element, "np"),
        pct=_integer(element, "pct"),
        fo=_word(element, "fo"),
        testing=_word(element, "testing"),
        discovery_method=_word(element, "discovery_method"),
    )


def _record(element: Element) -> Record:
    """One ``record`` element: its row, identifiers and authentication results."""
    row = _required_child(element, "row")
    evaluated = _required_child(row, "policy_evaluated")
    count = _integer(row, "count")
    if count is None:
        raise ReportError("record is missing <count>")
    identifiers = _child(element, "identifiers")
    auth_results = _child(element, "auth_results")
    return Record(
        source_ip=_ip(_required_text(row, "source_ip")),
        count=count,
        disposition=_required_text(evaluated, "disposition").lower(),
        dkim=_word(evaluated, "dkim"),
        spf=_word(evaluated, "spf"),
        reasons=tuple(
            PolicyOverride(
                type=_required_text(reason, "type").lower(), comment=_text(reason, "comment")
            )
            for reason in _children(evaluated, "reason")
        ),
        header_from=_optional_domain(identifiers, "header_from"),
        envelope_from=_optional_domain(identifiers, "envelope_from"),
        envelope_to=_optional_domain(identifiers, "envelope_to"),
        auth_results=tuple(_auth_results(auth_results)) if auth_results is not None else (),
    )


def _auth_results(element: Element) -> Iterator[AuthResult]:
    """The ``dkim`` and ``spf`` checks in an ``auth_results`` element, in document order.

    A check without a domain is kept with ``domain=None``: receivers send that for bounces, whose
    empty envelope sender leaves SPF nothing to check.
    """
    for check in element:
        kind = _local(check.tag)
        if kind not in ("dkim", "spf"):
            continue
        domain = _text(check, "domain")
        yield AuthResult(
            kind=kind,
            domain=_domain(domain) if domain is not None else None,
            result=_required_text(check, "result").lower(),
            selector=_text(check, "selector") if kind == "dkim" else None,
            scope=_word(check, "scope") if kind == "spf" else None,
            human_result=_text(check, "human_result"),
        )


def _local(tag: str) -> str:
    """An element's name without its ``{namespace}`` prefix."""
    return tag.rpartition("}")[2]


def _children(element: Element, name: str) -> Iterator[Element]:
    """The direct children of ``element`` with local name ``name``."""
    return (child for child in element if _local(child.tag) == name)


def _child(element: Element | None, name: str) -> Element | None:
    """The first direct child named ``name``, or None, also when ``element`` itself is None."""
    if element is None:
        return None
    return next(_children(element, name), None)


def _required_child(element: Element, name: str) -> Element:
    """The first direct child named ``name``; a report without it is not one this can read."""
    child = _child(element, name)
    if child is None:
        raise ReportError(f"<{_local(element.tag)}> is missing <{name}>")
    return child


def _strip(text: str | None) -> str | None:
    """``text`` without surrounding whitespace, or None when nothing is left."""
    if text is None:
        return None
    return text.strip() or None


def _text(element: Element | None, name: str) -> str | None:
    """The stripped text of child ``name``; None when it is absent, empty or only whitespace."""
    child = _child(element, name)
    return _strip(child.text) if child is not None else None


def _required_text(element: Element, name: str) -> str:
    """The stripped text of child ``name``, which must be present and not empty."""
    text = _text(element, name)
    if text is None:
        raise ReportError(f"<{_local(element.tag)}> is missing <{name}>")
    return text


def _word(element: Element, name: str) -> str | None:
    """An enumerated value such as ``pass`` or ``r``, lower-cased."""
    text = _text(element, name)
    return text.lower() if text is not None else None


def _domain(text: str) -> str:
    """A domain name, lower-cased and without a trailing dot."""
    return text.lower().rstrip(".")


def _policy_domain(text: str) -> str:
    """The domain a report is about, in the ASCII form DNS uses; it must be a usable name.

    The domain names the report's archive directory and file and is looked up in DNS, so a value
    that cannot be a domain is refused rather than stored: an empty one (``.`` or ``...`` lose
    every character to the trailing-dot rule), one with whitespace or an empty label, a label
    longer than 63 bytes, or a name longer than :data:`MAX_DOMAIN_LENGTH` bytes. A name in
    another script is kept in its IDNA (``xn--``) form, which is what a DNS question asks.
    """
    domain = _domain(text)
    if not domain or any(character.isspace() for character in domain):
        raise ReportError(f"<policy_published> has an invalid domain: {text[:100]!r}")
    try:
        ascii_form = domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        reason = getattr(error, "reason", error)
        raise ReportError(
            f"<policy_published> has an invalid domain: {text[:100]!r} ({reason})"
        ) from error
    if len(ascii_form) > MAX_DOMAIN_LENGTH:
        raise ReportError(
            f"<policy_published> has a domain longer than {MAX_DOMAIN_LENGTH} bytes: {text[:100]!r}"
        )
    return ascii_form


def _optional_domain(element: Element | None, name: str) -> str | None:
    """The domain in child ``name``, or None when it is absent or empty."""
    text = _text(element, name)
    return _domain(text) if text is not None else None


def _integer(element: Element, name: str) -> int | None:
    """The non-negative integer in child ``name``, or None when it is absent or empty.

    Only ASCII digits are accepted: ``int()`` alone would also take signs, underscores and
    digits from other scripts.
    """
    text = _text(element, name)
    if text is None:
        return None
    if not (text.isascii() and text.isdigit()):
        raise ReportError(f"<{name}> is not a non-negative integer: {text!r}")
    return int(text)


def _timestamp(element: Element, name: str) -> datetime:
    """The Unix time in child ``name`` as a timezone-aware UTC datetime."""
    seconds = _integer(element, name)
    if seconds is None:
        raise ReportError(f"<date_range> is missing <{name}>")
    try:
        return datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError) as error:
        raise ReportError(f"<{name}> is out of range: {seconds}") from error


def _ip(text: str) -> str:
    """An IPv4 or IPv6 address in its normal, compressed spelling."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as error:
        raise ReportError(f"<source_ip> is not an IP address: {text!r}") from error
