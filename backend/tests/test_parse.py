"""Parsing aggregate report XML, with the variations real reporters send."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from dmarc_dashboard.ingest import parse
from dmarc_dashboard.ingest.parse import parse_report
from dmarc_dashboard.ingest.types import (
    AuthResult,
    PolicyOverride,
    PublishedPolicy,
    Record,
    Report,
    ReportError,
)

FIXTURES = Path(__file__).parent / "fixtures" / "reports"
DAY_START = datetime(2023, 11, 14, tzinfo=UTC)
DAY_END_INCLUSIVE = datetime(2023, 11, 14, 23, 59, 59, tzinfo=UTC)
NEXT_DAY = datetime(2023, 11, 15, tzinfo=UTC)

METADATA = """
  <report_metadata>
    <org_name>example.net</org_name>
    <report_id>r1</report_id>
    <date_range><begin>1699920000</begin><end>1700006399</end></date_range>
  </report_metadata>"""
POLICY = "<policy_published><domain>example.com</domain></policy_published>"
ROW = """
    <row>
      <source_ip>192.0.2.1</source_ip>
      <count>1</count>
      <policy_evaluated><disposition>none</disposition></policy_evaluated>
    </row>"""


def fixture(name: str) -> Report:
    """Parse one of the fixture reports."""
    return parse_report((FIXTURES / name).read_bytes())


def report(metadata: str = METADATA, policy: str = POLICY, records: str = "") -> bytes:
    """A small report document built from the given fragments."""
    return f"<feedback>{metadata}{policy}{records}</feedback>".encode()


def record(row: str = ROW, rest: str = "") -> str:
    """One ``record`` element from a row and whatever follows it."""
    return f"<record>{row}{rest}</record>"


def test_a_full_rfc7489_report() -> None:
    assert fixture("rfc7489.xml") == Report(
        org_name="example.net",
        org_email="noreply-dmarc-support@example.net",
        report_id="12345678901234567890",
        begin=DAY_START,
        end=DAY_END_INCLUSIVE,
        version="1.0",
        extra_contact_info="https://support.example.net/dmarc",
        policy=PublishedPolicy(
            domain="example.com", adkim="r", aspf="s", p="quarantine", sp="reject", pct=50, fo="1"
        ),
        records=(
            Record(
                source_ip="192.0.2.10",
                count=3,
                disposition="none",
                dkim="pass",
                spf="fail",
                header_from="example.com",
                envelope_from="bounces.example.com",
                envelope_to="example.org",
                auth_results=(
                    AuthResult(
                        "dkim",
                        "example.com",
                        "pass",
                        selector="sel1",
                        human_result="good signature",
                    ),
                    AuthResult("dkim", "esp.example.net", "fail", selector="s2048"),
                    AuthResult("spf", "bounces.example.com", "softfail", scope="mfrom"),
                    AuthResult("spf", "mail.example.com", "pass", scope="helo"),
                ),
            ),
            Record(
                source_ip="2001:db8::1",
                count=0,
                disposition="quarantine",
                dkim="fail",
                spf="fail",
                header_from="example.com",
                reasons=(
                    PolicyOverride("forwarded", "looks forwarded"),
                    PolicyOverride("sampled_out"),
                ),
                auth_results=(AuthResult("spf", None, "none"),),
            ),
        ),
    )


def test_a_namespaced_dmarcbis_report() -> None:
    parsed = fixture("dmarcbis.xml")

    assert parsed.version is None
    assert parsed.end == NEXT_DAY
    assert parsed.policy == PublishedPolicy(
        domain="example.com",
        p="reject",
        sp="quarantine",
        np="reject",
        testing="n",
        discovery_method="treewalk",
    )
    assert parsed.records == (
        Record(
            source_ip="203.0.113.7",
            count=12,
            disposition="reject",
            dkim="fail",
            spf="fail",
            header_from="example.com",
            auth_results=(AuthResult("spf", "example.com", "fail", scope="mfrom"),),
        ),
    )


def test_namespaced_and_plain_documents_read_the_same() -> None:
    plain = (
        (FIXTURES / "dmarcbis.xml")
        .read_bytes()
        .replace(b' xmlns="urn:ietf:params:xml:ns:dmarc-2.0"', b"")
    )

    assert parse_report(plain) == fixture("dmarcbis.xml")


def test_an_amazon_ses_report_with_version_0_1_and_policy_left_out() -> None:
    parsed = fixture("ses.xml")

    assert parsed.version == "0.1"
    assert parsed.report_id == "a1b2$c3=d4@example.net <x>"
    assert parsed.policy == PublishedPolicy(domain="example.com", p="none")
    assert parsed.records[0].auth_results == ()
    assert parsed.extra_contact_info is None
    assert parsed.errors == ()


def test_a_microsoft_report_with_empty_elements_and_errors() -> None:
    parsed = fixture("microsoft.xml")

    assert parsed.end == NEXT_DAY
    assert parsed.extra_contact_info is None
    assert parsed.errors == ("Policy record could not be retrieved",)
    assert (parsed.policy.sp, parsed.policy.pct, parsed.policy.fo) == (None, None, "0")
    assert parsed.records[0].envelope_from is None
    assert parsed.records[0].envelope_to == "example.org"
    assert parsed.records[0].auth_results == (AuthResult("dkim", "example.com", "none"),)


def test_a_byte_order_mark_and_leading_whitespace_are_tolerated() -> None:
    xml = b"\xef\xbb\xbf\n  " + (FIXTURES / "ses.xml").read_bytes()

    assert parse_report(xml) == fixture("ses.xml")


def test_a_record_without_identifiers_or_auth_results() -> None:
    (only,) = parse_report(report(records=record())).records

    assert (only.header_from, only.dkim, only.spf, only.auth_results) == (None, None, None, ())


def test_unknown_elements_in_auth_results_are_ignored() -> None:
    xml = report(records=record(rest="<auth_results><arc>x</arc></auth_results>"))

    assert parse_report(xml).records[0].auth_results == ()


@pytest.mark.parametrize(
    ("xml", "reason"),
    [
        (b"<feedback>", "not well-formed XML"),
        (b"", "not well-formed XML"),
        (
            b'<!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><feedback>&b;</feedback>',
            "refused unsafe XML: EntitiesForbidden",
        ),
        (
            b'<!DOCTYPE f [<!ENTITY x SYSTEM "file:///etc/passwd">]><feedback>&x;</feedback>',
            "refused unsafe XML: EntitiesForbidden",
        ),
        (b"<html><body/></html>", "root element is <html>"),
        (report(metadata=""), "<feedback> is missing <report_metadata>"),
        (report(policy=""), "<feedback> is missing <policy_published>"),
        (report(policy="<policy_published/>"), "<policy_published> is missing <domain>"),
        (
            report(policy="<policy_published><domain> </domain></policy_published>"),
            "missing <domain>",
        ),
    ],
)
def test_documents_that_are_not_readable_reports(xml: bytes, reason: str) -> None:
    with pytest.raises(ReportError, match=reason):
        parse_report(xml)


def policy_domain(domain: str) -> bytes:
    """A small report about ``domain``."""
    return report(policy=f"<policy_published><domain>{domain}</domain></policy_published>")


@pytest.mark.parametrize(
    ("domain", "reason"),
    [
        (".", "has an invalid domain: '.'"),
        ("...", "has an invalid domain: '...'"),
        ("example .com", "has an invalid domain: 'example .com'"),
        ("example\t.com", "has an invalid domain"),
        ("example..com", r"has an invalid domain: 'example\.\.com' \(label empty"),
        ("a" * 64 + ".com", r"\(label too long\)"),
        (("a" * 63 + ".") * 4 + "com", "has a domain longer than 253 bytes"),
    ],
)
def test_a_policy_domain_that_cannot_be_a_domain_is_refused(domain: str, reason: str) -> None:
    with pytest.raises(ReportError, match=reason):
        parse_report(policy_domain(domain))


@pytest.mark.parametrize(
    ("domain", "parsed"),
    [
        ("Bücher.DE.", "xn--bcher-kva.de"),
        ("_dmarc-test.example.com", "_dmarc-test.example.com"),
        (("a" * 63 + ".") * 3 + "a" * 61, ("a" * 63 + ".") * 3 + "a" * 61),
    ],
)
def test_a_policy_domain_is_kept_in_its_ascii_form(domain: str, parsed: str) -> None:
    assert len(parsed) <= parse.MAX_DOMAIN_LENGTH
    assert parse_report(policy_domain(domain)).policy.domain == parsed


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ("<org_name>example.net</org_name>", "", "<report_metadata> is missing <org_name>"),
        ("<report_id>r1</report_id>", "<report_id></report_id>", "missing <report_id>"),
        (
            "<date_range><begin>1699920000</begin><end>1700006399</end></date_range>",
            "",
            "missing <date_range>",
        ),
        ("<begin>1699920000</begin>", "", "<date_range> is missing <begin>"),
        ("<end>1700006399</end>", "", "<date_range> is missing <end>"),
        ("<end>1700006399</end>", "<end>1699919999</end>", "ends before it begins"),
        ("<begin>1699920000</begin>", "<begin>-5</begin>", "<begin> is not a non-negative integer"),
        ("<end>1700006399</end>", f"<end>{10**20}</end>", "<end> is out of range"),
    ],
)
def test_report_metadata_that_cannot_be_read(old: str, new: str, reason: str) -> None:
    with pytest.raises(ReportError, match=reason):
        parse_report(report(metadata=METADATA.replace(old, new)))


@pytest.mark.parametrize("count", ["-1", "1.5", "+2", "1_000", "١", "two"])
def test_a_count_must_be_a_non_negative_integer(count: str) -> None:
    xml = report(records=record(ROW.replace("<count>1</count>", f"<count>{count}</count>")))

    with pytest.raises(ReportError, match="<count> is not a non-negative integer"):
        parse_report(xml)


def test_pct_must_be_an_integer() -> None:
    policy = "<policy_published><domain>example.com</domain><pct>half</pct></policy_published>"

    with pytest.raises(ReportError, match="<pct> is not a non-negative integer"):
        parse_report(report(policy=policy))


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ("<source_ip>192.0.2.1</source_ip>", "", "<row> is missing <source_ip>"),
        ("<source_ip>192.0.2.1</source_ip>", "<source_ip>192.0.2.300</source_ip>", "not an IP"),
        ("<count>1</count>", "", "record is missing <count>"),
        ("<disposition>none</disposition>", "", "<policy_evaluated> is missing <disposition>"),
        (
            "<policy_evaluated><disposition>none</disposition></policy_evaluated>",
            "",
            "<row> is missing <policy_evaluated>",
        ),
        (ROW, "", "<record> is missing <row>"),
    ],
)
def test_rows_that_cannot_be_read(old: str, new: str, reason: str) -> None:
    with pytest.raises(ReportError, match=reason):
        parse_report(report(records=record(ROW.replace(old, new))))


def test_a_reason_needs_a_type() -> None:
    row = ROW.replace("</disposition>", "</disposition><reason><comment>x</comment></reason>")

    with pytest.raises(ReportError, match="<reason> is missing <type>"):
        parse_report(report(records=record(row)))


def test_an_auth_result_needs_a_result() -> None:
    rest = "<auth_results><dkim><domain>example.com</domain></dkim></auth_results>"

    with pytest.raises(ReportError, match="<dkim> is missing <result>"):
        parse_report(report(records=record(rest=rest)))


def test_a_report_with_too_many_records_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parse, "MAX_RECORDS", 2)

    assert len(parse_report(report(records=record() * 2)).records) == 2
    with pytest.raises(ReportError, match="holds 3 records, more than the 2 accepted"):
        parse_report(report(records=record() * 3))


def test_the_record_cap_fits_within_the_size_cap() -> None:
    """A report at the record cap, with typical records, still decompresses within the size cap."""
    from dmarc_dashboard.ingest.extract import MAX_XML_SIZE

    typical = record(
        rest="<identifiers><header_from>example.com</header_from></identifiers>"
        "<auth_results><dkim><domain>example.com</domain><result>pass</result>"
        "<selector>s1</selector></dkim><spf><domain>example.com</domain>"
        "<result>pass</result></spf></auth_results>"
    )
    assert len(report(records=typical * parse.MAX_RECORDS)) < MAX_XML_SIZE
