"""Who sent the mail: a report record's source grouped into a named sender.

A domain owner reasons about "Google Workspace" or "Brevo", not about the hundreds of addresses
each sends from. :func:`guess_sender` turns what is known about a source -- its forward-confirmed
PTR name, its autonomous system, and the domains and selectors in the record's envelope and
signatures -- into one such sender, from a table of public identifiers.

The evidence is weighed in this order, strongest first:

1. a forward-confirmed PTR name under a provider's domain (the name's owner vouches for it);
2. a DKIM ``d=`` domain belonging to a provider (it held the signing key);
3. a DKIM selector a provider names its keys with (weaker: selectors are chosen by the signer);
4. the envelope-from domain, then the SPF domain (either can be forged; SPF passing is what
   makes them meaningful, and the caller decides whether to require it);
5. the autonomous system, for networks that belong to one provider.

A source matching none of them is grouped by its autonomous system, else its confirmed PTR name,
else its /24 (IPv4) or /48 (IPv6) network.

Limits:

* The addresses of a mailbox provider such as Google or Microsoft carry both mail its customers
  send and mail its users forward. When the address points at a mailbox provider but the
  signature or envelope points at a different known sender, the source is reported as that
  provider forwarding. Forwarding of mail with no recognisable signature or envelope -- a Gmail
  user's forwarding rule applied to mail signed only with the domain's own key -- is
  indistinguishable from the provider's own customers sending it, and is reported as the
  provider.
* Gmail and Google Workspace share addresses and are one sender; so are Outlook.com and
  Microsoft 365.
* A service that sends through an ESP's servers (a SaaS product on Amazon SES, say) is reported
  as the ESP whenever the ESP's PTR name is confirmed, because that is the stronger evidence.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

Kind = Literal["esp", "mailbox_provider", "forwarder", "unknown"]

#: How a sender's kind begins its key.
_KEY_PREFIX: dict[str, str] = {
    "esp": "esp",
    "mailbox_provider": "mailbox",
    "forwarder": "forwarder",
}


@dataclass(frozen=True)
class SenderGuess:
    """Who a source is taken to be, and on what evidence."""

    #: Stable across reports and releases: ``esp:brevo``, ``mailbox:google``,
    #: ``forwarder:google``, ``asn:64496``, ``ptr:mail.example.net``, ``net:192.0.2.0/24``.
    key: str
    #: For people: ``Brevo``, ``Forwarded by Microsoft 365 / Outlook.com``, an AS's organisation.
    name: str
    kind: Kind
    #: What matched, e.g. ``DKIM domain sendinblue.com`` or ``PTR *.google.com``.
    via: str


@dataclass(frozen=True)
class Sender:
    """One known sender and the public identifiers that give it away."""

    slug: str
    name: str
    kind: Kind
    #: Domains the sender owns: matched, with their subdomains, against confirmed PTR names,
    #: DKIM ``d=`` domains, envelope-from and SPF domains.
    domains: tuple[str, ...] = ()
    #: DKIM selectors the sender's instructions tell customers to publish, matched in full.
    selectors: tuple[str, ...] = ()
    #: Autonomous systems that carry only this sender's mail.
    asns: tuple[int, ...] = ()

    @property
    def key(self) -> str:
        """The sender's stable key."""
        return f"{_KEY_PREFIX[self.kind]}:{self.slug}"


@dataclass(frozen=True)
class SourceIdentity:
    """What is known about one source of a report record."""

    ip: str
    ptr: str | None = None
    ptr_confirmed: bool = False
    asn: int | None = None
    as_org: str | None = None
    #: A domain, or an address whose domain is used.
    envelope_from: str | None = None
    dkim_domains: tuple[str, ...] = ()
    dkim_selectors: tuple[str, ...] = ()
    spf_domain: str | None = None


#: The known senders. An entry earns its place with identifiers the provider documents or that
#: are unambiguous in mail headers; a sender with fewer, certain identifiers is better than one
#: with many guessed ones.
SENDERS: tuple[Sender, ...] = (
    Sender(
        "google",
        "Google Workspace / Gmail",
        "mailbox_provider",
        domains=("google.com", "gmail.com", "googlemail.com", "gappssmtp.com"),
        selectors=("google",),
        asns=(15169,),
    ),
    Sender(
        "microsoft",
        "Microsoft 365 / Outlook.com",
        "mailbox_provider",
        domains=(
            "outbound.protection.outlook.com",
            "onmicrosoft.com",
            "outlook.com",
            "hotmail.com",
        ),
        selectors=("selector1", "selector2"),
        asns=(8075,),
    ),
    Sender(
        "zoho",
        "Zoho Mail",
        "mailbox_provider",
        domains=("zoho.com", "zoho.eu", "zoho.in", "zohomail.com", "zohomail.eu"),
        asns=(2639,),
    ),
    Sender(
        "fastmail",
        "Fastmail",
        "mailbox_provider",
        domains=("messagingengine.com", "fastmail.com"),
        selectors=("fm1", "fm2", "fm3"),
    ),
    Sender(
        "proton",
        "Proton",
        "mailbox_provider",
        domains=("protonmail.ch", "proton.ch", "protonmail.com", "proton.me"),
        selectors=("protonmail", "protonmail2", "protonmail3"),
        asns=(62371,),
    ),
    Sender(
        "icloud",
        "iCloud",
        "mailbox_provider",
        domains=("icloud.com", "me.com", "mac.com"),
        asns=(714,),
    ),
    Sender("amazon-ses", "Amazon SES", "esp", domains=("amazonses.com",)),
    Sender(
        "brevo",
        "Brevo",
        "esp",
        domains=("brevo.com", "sendinblue.com", "sender-sib.com"),
        selectors=("brevo1", "brevo2"),
    ),
    Sender("sendgrid", "SendGrid", "esp", domains=("sendgrid.net",), asns=(11377,)),
    Sender(
        "mailchimp",
        "Mailchimp / Mandrill",
        "esp",
        domains=("mcsv.net", "mcdlv.net", "rsgsv.net", "mandrillapp.com"),
        selectors=("k1", "k2", "k3", "mandrill"),
    ),
    Sender("postmark", "Postmark", "esp", domains=("mtasv.net", "postmarkapp.com")),
    Sender("mailgun", "Mailgun", "esp", domains=("mailgun.net", "mailgun.org")),
    Sender("sparkpost", "SparkPost", "esp", domains=("sparkpostmail.com",)),
    Sender("salesforce", "Salesforce", "esp", domains=("salesforce.com", "exacttarget.com")),
    Sender("hubspot", "HubSpot", "esp", domains=("hubspotemail.net",)),
    Sender(
        "zendesk", "Zendesk", "esp", domains=("zendesk.com",), selectors=("zendesk1", "zendesk2")
    ),
    Sender("freshdesk", "Freshdesk", "esp", domains=("freshdesk.com",)),
    Sender("atlassian", "Atlassian", "esp", domains=("atlassian.net", "atlassian.com")),
    Sender("github", "GitHub", "esp", domains=("github.com",)),
    Sender("stripe", "Stripe", "esp", domains=("stripe.com",)),
    Sender("shopify", "Shopify", "esp", domains=("shopify.com", "shopifyemail.com")),
    Sender("klaviyo", "Klaviyo", "esp", domains=("klaviyomail.com",)),
    Sender("forwardemail", "Forward Email", "forwarder", domains=("forwardemail.net",)),
    Sender("improvmx", "ImprovMX", "forwarder", domains=("improvmx.com",)),
)

#: Postmark names its DKIM keys with a timestamp and ``pm``, e.g. ``20240101120000pm``.
_POSTMARK_SELECTOR = re.compile(r"\d{14}pm")
#: HubSpot's selectors are ``hs1-`` or ``hs2-`` followed by the account's number.
_HUBSPOT_SELECTOR = re.compile(r"hs[12]-\d+")
_BY_SLUG = {sender.slug: sender for sender in SENDERS}


@dataclass(frozen=True)
class _Match:
    """A sender and the evidence for it."""

    sender: Sender
    via: str


def _domain(value: str | None) -> str | None:
    """``value`` as a bare lower-case domain: no address part, no trailing dot; None if empty."""
    if not value:
        return None
    domain = value.rpartition("@")[2].strip().rstrip(".").lower()
    return domain or None


def _owner(domain: str) -> tuple[Sender, str] | None:
    """The sender owning ``domain`` or a parent of it, and the matching table domain."""
    for sender in SENDERS:
        for owned in sender.domains:
            if domain == owned or domain.endswith("." + owned):
                return sender, owned
    return None


def _by_ptr(source: SourceIdentity) -> _Match | None:
    """A sender from a forward-confirmed PTR name."""
    name = _domain(source.ptr) if source.ptr_confirmed else None
    found = _owner(name) if name else None
    return _Match(found[0], f"PTR *.{found[1]}") if found else None


def _by_domains(domains: Iterable[str | None], label: str) -> _Match | None:
    """A sender from the first of ``domains`` that one owns; ``label`` names the evidence."""
    for raw in domains:
        domain = _domain(raw)
        found = _owner(domain) if domain else None
        if found:
            return _Match(found[0], f"{label} {domain}")
    return None


def _selector_owner(selector: str) -> Sender | None:
    """The sender whose naming ``selector`` follows."""
    if _POSTMARK_SELECTOR.fullmatch(selector):
        return _BY_SLUG["postmark"]
    if _HUBSPOT_SELECTOR.fullmatch(selector):
        return _BY_SLUG["hubspot"]
    for sender in SENDERS:
        if selector in sender.selectors:
            return sender
    return None


def _by_selector(selectors: Iterable[str]) -> _Match | None:
    """A sender from the first DKIM selector one is known to use."""
    for raw in selectors:
        selector = raw.strip().lower()
        sender = _selector_owner(selector)
        if sender:
            return _Match(sender, f"DKIM selector {selector}")
    return None


def _by_message(source: SourceIdentity) -> _Match | None:
    """A sender from the record's signatures and envelope, strongest evidence first."""
    return (
        _by_domains(source.dkim_domains, "DKIM domain")
        or _by_selector(source.dkim_selectors)
        or _by_domains([source.envelope_from], "envelope from")
        or _by_domains([source.spf_domain], "SPF domain")
    )


def _asn_label(source: SourceIdentity) -> str:
    """How a source's autonomous system is named as evidence: number, and organisation if known."""
    return f"ASN {source.asn} {source.as_org}" if source.as_org else f"ASN {source.asn}"


def _by_asn(source: SourceIdentity) -> _Match | None:
    """A sender from an autonomous system that carries only its mail."""
    if source.asn is None:
        return None
    for sender in SENDERS:
        if source.asn in sender.asns:
            return _Match(sender, _asn_label(source))
    return None


def _guess(match: _Match) -> SenderGuess:
    """The guess a match stands for."""
    return SenderGuess(match.sender.key, match.sender.name, match.sender.kind, match.via)


def _forwarded(network: _Match | None, message: _Match | None) -> SenderGuess | None:
    """The forwarding guess when a mailbox provider's address carries another sender's mail.

    None unless ``network`` is a mailbox provider and ``message`` is a different known sender.
    """
    if (
        network is None
        or message is None
        or network.sender.kind != "mailbox_provider"
        or message.sender == network.sender
    ):
        return None
    return SenderGuess(
        f"forwarder:{network.sender.slug}",
        f"Forwarded by {network.sender.name}",
        "forwarder",
        f"{network.via}; {message.via}",
    )


def _unknown(source: SourceIdentity) -> SenderGuess:
    """A sender for a source nothing in the table recognises.

    A confirmed name comes before the network, so a server of one's own on shared hosting is
    told apart from everything else that host's network sends.
    """
    ptr = _domain(source.ptr) if source.ptr_confirmed else None
    if ptr:
        return SenderGuess(f"ptr:{ptr}", ptr, "unknown", f"PTR {ptr}")
    if source.asn is not None:
        name = source.as_org or f"AS{source.asn}"
        return SenderGuess(f"asn:{source.asn}", name, "unknown", _asn_label(source))
    try:
        address = ipaddress.ip_address(source.ip.strip())
    except ValueError:
        return SenderGuess(f"ip:{source.ip}", source.ip, "unknown", "address")
    prefix = 24 if address.version == 4 else 48
    network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    return SenderGuess(f"net:{network}", str(network), "unknown", f"network {network}")


def guess_sender(source: SourceIdentity) -> SenderGuess:
    """The sender ``source`` most likely is; see the module's description for the rules."""
    message = _by_message(source)
    ptr = _by_ptr(source)
    if ptr:
        return _forwarded(ptr, message) or _guess(ptr)
    asn = _by_asn(source)
    if message:
        return _forwarded(asn, message) or _guess(message)
    return _guess(asn) if asn else _unknown(source)
