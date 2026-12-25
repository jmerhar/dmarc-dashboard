"""Grouping a report record's source into a named sender."""

from __future__ import annotations

import pytest

from dmarc_dashboard.senders import SENDERS, SenderGuess, SourceIdentity, guess_sender

IP = "192.0.2.10"


def guess(**fields: object) -> SenderGuess:
    """The guess for a source at :data:`IP` with ``fields``."""
    return guess_sender(SourceIdentity(ip=str(fields.pop("ip", IP)), **fields))


# --- Each kind of evidence ----------------------------------------------------------------------


def test_a_confirmed_ptr_name_identifies_the_sender() -> None:
    """A forward-confirmed name under a provider's domain names it, case and dot aside."""
    assert guess(
        ptr="Mail-DB8EUR05.outbound.protection.outlook.com.", ptr_confirmed=True
    ) == SenderGuess(
        "mailbox:microsoft",
        "Microsoft 365 / Outlook.com",
        "mailbox_provider",
        "PTR *.outbound.protection.outlook.com",
    )


def test_an_unconfirmed_ptr_name_is_not_evidence() -> None:
    """Anyone can set the PTR of their own address to a provider's name."""
    result = guess(ptr="mail-a1.google.com", ptr_confirmed=False)
    assert result == SenderGuess(
        "net:192.0.2.0/24", "192.0.2.0/24", "unknown", "network 192.0.2.0/24"
    )


def test_a_ptr_name_must_end_at_a_label_boundary() -> None:
    """``notgoogle.com`` is not under ``google.com``."""
    assert guess(ptr="mail.notgoogle.com", ptr_confirmed=True).key == "ptr:mail.notgoogle.com"


def test_a_dkim_domain_identifies_the_sender() -> None:
    """The first DKIM domain a provider owns names it."""
    result = guess(dkim_domains=("customer.example", "sendinblue.com"))
    assert result == SenderGuess("esp:brevo", "Brevo", "esp", "DKIM domain sendinblue.com")


@pytest.mark.parametrize(
    ("selector", "key"),
    [
        ("google", "mailbox:google"),
        ("selector1", "mailbox:microsoft"),
        ("K2", "esp:mailchimp"),
        ("mandrill", "esp:mailchimp"),
        ("zendesk1", "esp:zendesk"),
        ("fm3", "mailbox:fastmail"),
        ("protonmail2", "mailbox:proton"),
        ("brevo1", "esp:brevo"),
        ("20240101120000pm", "esp:postmark"),
        ("hs1-12345", "esp:hubspot"),
    ],
)
def test_a_providers_dkim_selector_identifies_it(selector: str, key: str) -> None:
    """Selectors a provider tells its customers to publish point at that provider."""
    result = guess(dkim_domains=("customer.example",), dkim_selectors=(selector,))
    assert result.key == key
    assert result.via == f"DKIM selector {selector.lower()}"


@pytest.mark.parametrize("selector", ["s1", "default", "2024pm", "hs3-1", "hs1-abc"])
def test_a_generic_selector_says_nothing(selector: str) -> None:
    """Selectors many signers use, or near misses of a provider's pattern, are not evidence."""
    assert guess(dkim_selectors=(selector,)).kind == "unknown"


def test_the_envelope_from_identifies_the_sender() -> None:
    """The domain of an envelope-from address is matched like a domain."""
    result = guess(envelope_from="bounce-md_123@mandrillapp.com")
    assert result == SenderGuess(
        "esp:mailchimp", "Mailchimp / Mandrill", "esp", "envelope from mandrillapp.com"
    )


def test_the_spf_domain_identifies_the_sender() -> None:
    """The SPF domain is the last of the message's identifiers to be tried."""
    result = guess(envelope_from="customer.example", spf_domain="eu-west-1.amazonses.com.")
    assert result == SenderGuess(
        "esp:amazon-ses", "Amazon SES", "esp", "SPF domain eu-west-1.amazonses.com"
    )


def test_an_asn_identifies_the_sender() -> None:
    """An autonomous system that belongs to one provider names it."""
    result = guess(asn=11377, as_org="SENDGRID")
    assert result == SenderGuess("esp:sendgrid", "SendGrid", "esp", "ASN 11377 SENDGRID")


def test_an_asn_without_an_organisation() -> None:
    """The evidence names the number alone when the organisation is unknown."""
    assert guess(asn=15169).via == "ASN 15169"


def test_a_forwarding_service_is_a_forwarder() -> None:
    """Forwarding services are their own kind."""
    result = guess(ptr="mx1.forwardemail.net", ptr_confirmed=True)
    assert (result.key, result.kind) == ("forwarder:forwardemail", "forwarder")


# --- Order of evidence --------------------------------------------------------------------------


def test_a_confirmed_ptr_outranks_the_message() -> None:
    """An ESP's confirmed name wins over a different sender's signature."""
    result = guess(
        ptr="a8-30.smtp-out.amazonses.com",
        ptr_confirmed=True,
        dkim_domains=("atlassian.net",),
    )
    assert (result.key, result.via) == ("esp:amazon-ses", "PTR *.amazonses.com")


def test_the_dkim_domain_outranks_the_selector() -> None:
    """A provider's signing domain wins over another's selector."""
    result = guess(dkim_domains=("mailgun.org",), dkim_selectors=("k1",))
    assert result.key == "esp:mailgun"


def test_the_selector_outranks_the_envelope() -> None:
    """A selector wins over the envelope."""
    result = guess(dkim_selectors=("zendesk2",), envelope_from="bounces.sparkpostmail.com")
    assert result.key == "esp:zendesk"


def test_the_envelope_outranks_the_spf_domain() -> None:
    """The envelope-from wins over the SPF domain."""
    result = guess(envelope_from="mtasv.net", spf_domain="mailgun.org")
    assert result.key == "esp:postmark"


def test_the_message_outranks_an_esp_asn() -> None:
    """An ESP's network does not override the message's own identifiers."""
    result = guess(asn=11377, dkim_domains=("stripe.com",))
    assert (result.key, result.via) == ("esp:stripe", "DKIM domain stripe.com")


def test_the_same_provider_on_both_sides_is_that_provider() -> None:
    """Google's address and Google's selector are Google sending, not forwarding."""
    result = guess(asn=15169, as_org="GOOGLE", dkim_selectors=("google",))
    assert (result.key, result.via) == ("mailbox:google", "DKIM selector google")


# --- Forwarding by mailbox providers ------------------------------------------------------------


def test_a_mailbox_providers_ptr_with_another_senders_signature_is_forwarding() -> None:
    """Google's server carrying mail Brevo signed is Google forwarding it."""
    result = guess(ptr="mail-yw1-f170.google.com", ptr_confirmed=True, dkim_domains=("brevo.com",))
    assert result == SenderGuess(
        "forwarder:google",
        "Forwarded by Google Workspace / Gmail",
        "forwarder",
        "PTR *.google.com; DKIM domain brevo.com",
    )


def test_a_mailbox_providers_asn_with_another_senders_envelope_is_forwarding() -> None:
    """Microsoft's network carrying mail with SendGrid's envelope is Microsoft forwarding it."""
    result = guess(asn=8075, as_org="MICROSOFT-CORP-MSN-AS-BLOCK", envelope_from="sendgrid.net")
    assert result.key == "forwarder:microsoft"
    assert result.via == "ASN 8075 MICROSOFT-CORP-MSN-AS-BLOCK; envelope from sendgrid.net"


def test_a_mailbox_provider_with_no_known_message_identifiers_is_the_provider() -> None:
    """Without a foreign signature, Google's address is Google, forwarding or not."""
    result = guess(ptr="mail-a1.google.com", ptr_confirmed=True, dkim_domains=("customer.example",))
    assert result.key == "mailbox:google"


def test_an_esp_never_counts_as_forwarding() -> None:
    """Only mailbox providers forward; an ESP's name with another signature is the ESP."""
    result = guess(
        ptr="o1.outbound-mail.sendgrid.net", ptr_confirmed=True, dkim_domains=("github.com",)
    )
    assert result.key == "esp:sendgrid"


# --- Unknown sources ----------------------------------------------------------------------------


def test_an_unknown_source_with_a_confirmed_name_is_grouped_by_it() -> None:
    """A confirmed name comes before the network the address belongs to."""
    result = guess(asn=64496, as_org="Example Networks", ptr="mx.example.net", ptr_confirmed=True)
    assert result == SenderGuess(
        "ptr:mx.example.net", "mx.example.net", "unknown", "PTR mx.example.net"
    )


def test_an_unknown_source_is_grouped_by_its_autonomous_system() -> None:
    """Without a confirmed name, the AS is the group."""
    result = guess(asn=64496, as_org="Example Networks", ptr="mx.example.net")
    assert result == SenderGuess(
        "asn:64496", "Example Networks", "unknown", "ASN 64496 Example Networks"
    )


def test_an_unknown_autonomous_system_without_an_organisation_is_named_by_number() -> None:
    """With no organisation, the AS is named by its number."""
    assert guess(asn=64511).name == "AS64511"


def test_an_unknown_source_without_an_asn_is_grouped_by_its_confirmed_name() -> None:
    """A confirmed PTR name is lower-cased and loses its trailing dot."""
    result = guess(ptr="MX.Example.NET.", ptr_confirmed=True)
    assert result == SenderGuess(
        "ptr:mx.example.net", "mx.example.net", "unknown", "PTR mx.example.net"
    )


def test_an_unknown_ipv4_source_is_grouped_by_its_24() -> None:
    """With nothing else known, an IPv4 address is grouped by its /24."""
    assert guess(ip="198.51.100.77").key == "net:198.51.100.0/24"


def test_an_unknown_ipv6_source_is_grouped_by_its_48() -> None:
    """With nothing else known, an IPv6 address is grouped by its /48."""
    result = guess(ip="2001:db8:abcd:12::1")
    assert result == SenderGuess(
        "net:2001:db8:abcd::/48", "2001:db8:abcd::/48", "unknown", "network 2001:db8:abcd::/48"
    )


def test_a_source_that_is_not_an_address_is_grouped_by_itself() -> None:
    """A malformed address from a report still gets a stable key."""
    assert guess(ip="not-an-ip") == SenderGuess("ip:not-an-ip", "not-an-ip", "unknown", "address")


def test_empty_identifiers_are_ignored() -> None:
    """Empty or dot-only domains and blank envelopes match nothing."""
    result = guess(
        ip="2001:db8::1",
        ptr="",
        ptr_confirmed=True,
        envelope_from="user@",
        dkim_domains=("", "."),
        spf_domain="",
    )
    assert result.key == "net:2001:db8::/48"


def test_ipv6_sources_match_like_ipv4_ones() -> None:
    """A Google IPv6 address with a confirmed name is Google."""
    result = guess(ip="2001:db8:4860::1", ptr="mail-ed1-x52a.google.com", ptr_confirmed=True)
    assert result.key == "mailbox:google"


# --- The table ----------------------------------------------------------------------------------


def test_the_table_has_unique_slugs_domains_selectors_and_asns() -> None:
    """No identifier belongs to two senders, so the table's order never decides a match."""
    for attribute in ("slug", "domains", "selectors", "asns"):
        values = [
            value
            for sender in SENDERS
            for value in (
                [getattr(sender, attribute)] if attribute == "slug" else getattr(sender, attribute)
            )
        ]
        assert len(values) == len(set(values)), attribute


def test_table_domains_are_normalised() -> None:
    """Table domains are lower case without a trailing dot, as inputs are normalised to."""
    for sender in SENDERS:
        for domain in sender.domains:
            assert domain == domain.lower().strip(".")
        assert sender.kind != "unknown"
