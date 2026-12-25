"""The DNS checks of DMARC, SPF, DKIM, MX, MTA-STS and TLS-RPT records, against a fake resolver."""

import base64
import json

import dns.rdata
import dns.resolver
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from dmarc_dashboard import dns_checks
from dmarc_dashboard.dns_checks import (
    DmarcParseError,
    DnsLookupError,
    DnsResolver,
    DomainCheck,
    Finding,
    carry_forward,
    check_dkim,
    check_dmarc,
    check_domain,
    check_mail_extras,
    check_spf,
    diff_checks,
    parse_dmarc,
)

pytestmark = pytest.mark.usefixtures("no_network")


class FakeResolver:
    """A dict-backed :class:`dns_checks.Resolver` that records every name it is asked about.

    Names listed in ``failing`` raise :class:`DnsLookupError`, as a SERVFAIL would.
    """

    def __init__(
        self,
        txt: dict[str, list[str]] | None = None,
        mx: dict[str, list[str]] | None = None,
        addresses: dict[str, list[str]] | None = None,
        failing: frozenset[str] = frozenset(),
    ) -> None:
        """Answer from the given tables; anything not in them does not exist."""
        self.tables = {"txt": txt or {}, "mx": mx or {}, "addresses": addresses or {}}
        self.failing = failing
        self.queries: list[tuple[str, str]] = []

    def _answer(self, kind: str, name: str) -> list[str]:
        """Look ``name`` up in the ``kind`` table, recording the query."""
        self.queries.append((kind, name))
        if name in self.failing:
            raise DnsLookupError(f"{kind} lookup of {name} failed")
        return list(self.tables[kind].get(name, []))

    async def txt(self, name: str) -> list[str]:
        """The TXT records of ``name``."""
        return self._answer("txt", name)

    async def mx(self, name: str) -> list[str]:
        """The MX hosts of ``name``."""
        return self._answer("mx", name)

    async def addresses(self, name: str) -> list[str]:
        """The addresses of ``name``."""
        return self._answer("addresses", name)


def codes(findings: list[Finding]) -> list[str]:
    """The codes of ``findings``, in order."""
    return [finding.code for finding in findings]


def by_code(findings: list[Finding], code: str) -> Finding:
    """The one finding with ``code``."""
    (match,) = [finding for finding in findings if finding.code == code]
    return match


def rsa_key(bits: int) -> str:
    """A base64 DER SubjectPublicKeyInfo of an RSA key of ``bits`` bits."""
    if bits < 1024:
        public = rsa.RSAPublicNumbers(65537, (1 << (bits - 1)) | 1).public_key()
    else:
        public = rsa.generate_private_key(65537, bits).public_key()
    der = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


# --- The dnspython resolver ------------------------------------------------------------------


class FakeDnsPython:
    """Stands in for ``dns.asyncresolver.Resolver``: answers from a table or raises."""

    def __init__(self, answers: dict[tuple[str, str], list[str] | Exception]) -> None:
        """Answer ``(name, rdtype)`` with zone-file rdata text, or raise the stored exception."""
        self.answers = answers
        self.lifetime = 0.0

    async def resolve(self, name: str, rdtype: str) -> list[dns.rdata.Rdata]:
        """The rdata for ``name`` and ``rdtype``."""
        answer = self.answers.get((name, rdtype), dns.resolver.NXDOMAIN())
        if isinstance(answer, Exception):
            raise answer
        return [dns.rdata.from_text("IN", rdtype, text) for text in answer]


async def test_dns_resolver_joins_txt_strings_and_orders_mx() -> None:
    fake = FakeDnsPython(
        {
            ("example.com", "TXT"): ['"v=spf1 " "-all"', '"other"'],
            ("example.com", "MX"): ["20 backup.example.com.", "10 mx.example.com."],
            ("null.example.com", "MX"): ["0 ."],
            ("example.com", "A"): ["192.0.2.1"],
            ("example.com", "AAAA"): ["2001:db8::1"],
        }
    )
    resolver = DnsResolver(fake, timeout=2.5)

    assert fake.lifetime == 2.5
    assert await resolver.txt("example.com") == ["v=spf1 -all", "other"]
    assert await resolver.mx("example.com") == ["mx.example.com", "backup.example.com"]
    assert await resolver.mx("null.example.com") == ["."]
    assert await resolver.addresses("example.com") == ["192.0.2.1", "2001:db8::1"]


async def test_dns_resolver_reads_absent_names_and_types_as_empty() -> None:
    fake = FakeDnsPython({("example.com", "TXT"): dns.resolver.NoAnswer()})
    resolver = DnsResolver(fake)

    assert await resolver.txt("example.com") == []
    assert await resolver.txt("missing.example.com") == []


@pytest.mark.parametrize(
    "error", [dns.resolver.NoNameservers(), dns.resolver.LifetimeTimeout(timeout=1.0, errors=[])]
)
async def test_dns_resolver_raises_on_failures(error: Exception) -> None:
    resolver = DnsResolver(FakeDnsPython({("example.com", "TXT"): error}))

    with pytest.raises(DnsLookupError, match="TXT lookup of example.com failed"):
        await resolver.txt("example.com")


def test_dns_resolver_defaults_to_the_system_resolver() -> None:
    resolver = DnsResolver(timeout=3.0)

    assert resolver._resolver.lifetime == 3.0


# --- Parsing DMARC ---------------------------------------------------------------------------


def test_parse_dmarc_reads_every_tag_case_and_space_insensitively() -> None:
    record = parse_dmarc(
        " V = dmarc1 ; P=Reject; sp=quarantine; NP=reject; pct=50; "
        "rua=mailto:a@example.com, mailto:b@example.net!10m; ruf=mailto:f@example.com; "
        "adkim=S; aspf=s; fo=1:d; ri=3600; t=Y; psd=n; future=ignored;;"
    )

    assert record == dns_checks.DmarcRecord(
        p="reject",
        sp="quarantine",
        np="reject",
        pct=50,
        rua=["mailto:a@example.com", "mailto:b@example.net!10m"],
        ruf=["mailto:f@example.com"],
        adkim="s",
        aspf="s",
        fo="1:d",
        ri=3600,
        t=True,
        psd="n",
    )


def test_parse_dmarc_fills_in_defaults() -> None:
    assert parse_dmarc("v=DMARC1; p=none") == dns_checks.DmarcRecord(p="none")


@pytest.mark.parametrize(
    ("record", "error"),
    [
        ("", "does not start with v=DMARC1"),
        ("p=none; v=DMARC1", "does not start with v=DMARC1"),
        ("v=DMARC2; p=none", "does not start with v=DMARC1"),
        ("v=DMARC1; rua=mailto:a@example.com", "no p= policy"),
        ("v=DMARC1; p=none; p=reject", "p tag appears more than once"),
        ("v=DMARC1; p=none; v=DMARC1", "v tag appears more than once"),
        ("v=DMARC1; p=block", "p=block is not none, quarantine or reject"),
        ("v=DMARC1; p=none; sp=maybe", "sp=maybe is not none"),
        ("v=DMARC1; p=none; pct=101", "pct=101 is not a whole number 0 to 100"),
        ("v=DMARC1; p=none; pct=half", "pct=half is not a whole number"),
        ("v=DMARC1; p=none; ri=0", "ri=0 is not a whole number at least 1"),
        ("v=DMARC1; p=none; adkim=x", "adkim=x is not one of r, s"),
        ("v=DMARC1; p=none; t=maybe", "t=maybe is not one of y, n"),
        ("v=DMARC1; p=none; psd=x", "psd=x is not one of y, n, u"),
        ("v=DMARC1; p=none; garbage", "'garbage' is not a tag=value pair"),
    ],
)
def test_parse_dmarc_rejects_invalid_records(record: str, error: str) -> None:
    with pytest.raises(DmarcParseError, match=error):
        parse_dmarc(record)


# --- Checking DMARC --------------------------------------------------------------------------

GOOD_DMARC = "v=DMARC1; p=reject; np=reject; rua=mailto:dmarc@example.com"


async def dmarc(record: str | list[str], **txt: list[str]) -> dns_checks.DmarcResult:
    """Check example.com with ``record`` at ``_dmarc.example.com`` and any extra TXT names."""
    records = [record] if isinstance(record, str) else record
    resolver = FakeResolver(txt={"_dmarc.example.com": records, **txt})
    return await check_dmarc("example.com", resolver)


async def test_a_sound_dmarc_record_raises_nothing() -> None:
    result = await dmarc(GOOD_DMARC)

    assert result.record == GOOD_DMARC
    assert result.inherited_from is None
    assert result.findings == []


async def test_dmarc_missing() -> None:
    result = await check_dmarc("example.com", FakeResolver())

    assert result.record is None
    assert codes(result.findings) == ["dmarc_missing"]
    assert result.findings[0].severity == "problem"


async def test_dmarc_ignores_unrelated_txt_records_beside_it() -> None:
    result = await dmarc([GOOD_DMARC, "some-verification=abc"])

    assert result.findings == []


async def test_dmarc_multiple_records() -> None:
    result = await dmarc([GOOD_DMARC, "v=DMARC1; p=none"])

    assert codes(result.findings) == ["dmarc_multiple"]
    assert "2 DMARC records" in result.findings[0].message


async def test_dmarc_txt_without_the_version_tag_is_a_syntax_error() -> None:
    result = await dmarc("v=DMARC 1; p=reject")

    assert result.record == "v=DMARC 1; p=reject"
    assert codes(result.findings) == ["dmarc_syntax_error"]


async def test_dmarc_syntax_error_names_the_problem() -> None:
    result = await dmarc("v=DMARC1; p=reject; pct=200")

    (finding,) = result.findings
    assert finding.code == "dmarc_syntax_error"
    assert "pct=200" in finding.message


async def test_dmarc_policy_none_is_monitoring_only() -> None:
    result = await dmarc("v=DMARC1; p=none; pct=10; rua=mailto:d@example.com")

    # pct is moot under p=none, so only the policy itself is reported.
    assert codes(result.findings) == ["dmarc_policy_none", "dmarc_np_missing"]
    assert by_code(result.findings, "dmarc_policy_none").severity == "warning"


async def test_dmarc_partial_pct() -> None:
    result = await dmarc("v=DMARC1; p=quarantine; pct=25; np=quarantine; rua=mailto:d@example.com")

    assert codes(result.findings) == ["dmarc_pct_partial"]
    assert "pct=25" in result.findings[0].message


async def test_dmarc_subdomain_policy_weaker_than_domain_policy() -> None:
    result = await dmarc("v=DMARC1; p=reject; sp=none; np=none; rua=mailto:d@example.com")

    assert codes(result.findings) == ["dmarc_sp_weaker"]
    assert result.findings[0].detail == {"p": "reject", "sp": "none"}


async def test_dmarc_stronger_subdomain_policy_is_fine() -> None:
    result = await dmarc("v=DMARC1; p=quarantine; sp=reject; rua=mailto:d@example.com")

    assert result.findings == []


async def test_dmarc_np_missing_falls_back_to_the_subdomain_policy() -> None:
    result = await dmarc("v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com")

    assert codes(result.findings) == ["dmarc_sp_weaker", "dmarc_np_missing"]
    assert by_code(result.findings, "dmarc_np_missing").detail == {"fallback": "quarantine"}


async def test_dmarc_np_weaker_than_its_fallback() -> None:
    result = await dmarc("v=DMARC1; p=reject; np=quarantine; rua=mailto:d@example.com")

    assert codes(result.findings) == ["dmarc_np_weaker"]
    assert result.findings[0].severity == "info"


async def test_dmarc_testing_mode_and_strict_alignment() -> None:
    result = await dmarc(GOOD_DMARC + "; t=y; adkim=s")

    assert codes(result.findings) == ["dmarc_testing", "dmarc_strict_alignment"]
    assert by_code(result.findings, "dmarc_strict_alignment").detail == {"strict": ["adkim"]}


async def test_dmarc_without_rua_gets_no_reports() -> None:
    result = await dmarc("v=DMARC1; p=reject; np=reject; ruf=mailto:f@example.com")

    assert codes(result.findings) == ["dmarc_no_rua"]
    assert result.findings[0].severity == "problem"


async def test_dmarc_reports_within_the_organisation_need_no_authorisation() -> None:
    resolver = FakeResolver(
        txt={
            "_dmarc.example.com": [
                "v=DMARC1; p=reject; np=reject; rua=mailto:d@reports.Example.com"
            ]
        }
    )

    result = await check_dmarc("example.com", resolver)

    assert result.findings == []
    assert resolver.queries == [("txt", "_dmarc.example.com")]


async def test_dmarc_external_report_address_without_authorisation() -> None:
    result = await dmarc(
        "v=DMARC1; p=reject; np=reject; "
        "rua=mailto:a@reports.example.net!10m,mailto:b@example.org,https://example.org/r,mailto:nobody",
        **{"example.com._report._dmarc.example.org": ["v=DMARC1"]},
    )

    (finding,) = result.findings
    assert finding.code == "dmarc_rua_unauthorised"
    assert finding.detail == {
        "report_domain": "reports.example.net",
        "authorisation_record": "example.com._report._dmarc.reports.example.net",
    }


async def test_dmarc_external_authorisation_must_be_a_dmarc_record() -> None:
    result = await dmarc(
        "v=DMARC1; p=reject; np=reject; rua=mailto:a@example.org",
        **{"example.com._report._dmarc.example.org": ["something else"]},
    )

    assert codes(result.findings) == ["dmarc_rua_unauthorised"]


async def test_subdomain_inherits_the_parent_record() -> None:
    resolver = FakeResolver(
        txt={"_dmarc.example.com": ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com"]}
    )

    result = await check_dmarc("mail.eu.example.com", resolver)

    assert result.inherited_from == "example.com"
    assert result.record.startswith("v=DMARC1; p=reject")
    assert codes(result.findings) == ["dmarc_inherited"]
    assert result.findings[0].detail == {"parent": "example.com", "policy": "quarantine"}
    assert ("txt", "_dmarc.eu.example.com") in resolver.queries


async def test_subdomain_inheriting_none_is_warned() -> None:
    resolver = FakeResolver(txt={"_dmarc.example.com": ["v=DMARC1; p=none"]})

    result = await check_dmarc("eu.example.com", resolver)

    assert codes(result.findings) == ["dmarc_inherited", "dmarc_policy_none"]


async def test_subdomain_skips_parents_with_unusable_records() -> None:
    resolver = FakeResolver(
        txt={
            "_dmarc.b.example.com": ["v=DMARC1; p=none", "v=DMARC1; p=reject"],
            "_dmarc.example.com": ["v=DMARC1; p=bogus"],
        }
    )

    result = await check_dmarc("a.b.example.com", resolver)

    assert codes(result.findings) == ["dmarc_missing"]
    assert result.inherited_from is None


# --- SPF -------------------------------------------------------------------------------------


async def spf(record: str, **kwargs: dict[str, list[str]]) -> dns_checks.SpfResult:
    """Check example.com with ``record`` as its SPF record; ``kwargs`` extend the fake tables."""
    txt = {"example.com": ["google-site-verification=x", record], **kwargs.pop("txt", {})}
    return await check_spf("example.com", FakeResolver(txt=txt, **kwargs))


async def test_spf_strict_record_with_addresses_only() -> None:
    result = await spf("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all exp=explain.example.com")

    assert result.findings == []
    assert (result.lookups, result.void_lookups) == (0, 0)


async def test_spf_missing() -> None:
    result = await check_spf("example.com", FakeResolver(txt={"example.com": ["v=spf10"]}))

    assert codes(result.findings) == ["spf_missing"]
    assert result.lookups is None


async def test_spf_multiple() -> None:
    resolver = FakeResolver(txt={"example.com": ["v=spf1 -all", "v=spf1 mx -all"]})

    result = await check_spf("example.com", resolver)

    assert codes(result.findings) == ["spf_multiple"]
    assert result.lookups is None


@pytest.mark.parametrize(
    ("record", "code", "severity"),
    [
        ("v=spf1 +all", "spf_pass_all", "problem"),
        ("v=spf1 all", "spf_pass_all", "problem"),
        ("v=spf1 ?all", "spf_neutral_all", "warning"),
        ("v=spf1 ~ALL", "spf_softfail_all", "info"),
        ("v=spf1 ip4:192.0.2.1", "spf_no_all", "warning"),
    ],
)
async def test_spf_all_qualifiers(record: str, code: str, severity: str) -> None:
    result = await spf(record)

    assert [(f.code, f.severity) for f in result.findings] == [(code, severity)]


async def test_spf_counts_lookups_through_includes() -> None:
    result = await spf(
        "v=spf1 a mx/24 a:www.example.com/24 include:_spf.example.net -all",
        txt={"_spf.example.net": ["v=spf1 include:_s2.example.net exists:x.example.net +all"]},
        addresses={"example.com": ["192.0.2.1"], "www.example.com": ["192.0.2.2"]},
        mx={"example.com": ["mx.example.com"]},
    )

    # The included record's +all does not decide the result; the domain's own -all does.
    assert codes(result.findings) == ["spf_include_broken"]
    # a, mx, a:, include, include, exists: six; _s2 and x.example.net answer nothing.
    assert (result.lookups, result.void_lookups) == (6, 2)


async def test_spf_redirect_is_followed_and_decides_the_result() -> None:
    result = await spf(
        "v=spf1 redirect=_spf.example.net",
        txt={"_spf.example.net": ["v=spf1 ip4:192.0.2.1 ~all"]},
    )

    assert codes(result.findings) == ["spf_softfail_all"]
    assert result.lookups == 1


async def test_spf_redirect_without_all_in_the_target_is_reported() -> None:
    result = await spf(
        "v=spf1 redirect=_spf.example.net",
        txt={"_spf.example.net": ["v=spf1 ip4:192.0.2.1"]},
    )

    assert codes(result.findings) == ["spf_no_all"]
    assert "_spf.example.net" in result.findings[0].message


async def test_spf_redirect_is_ignored_beside_all() -> None:
    result = await spf("v=spf1 -all redirect=_spf.example.net")

    assert result.findings == []
    assert result.lookups == 0


async def test_spf_too_many_lookups() -> None:
    includes = " ".join(f"include:s{n}.example.net" for n in range(11))
    txt = {f"s{n}.example.net": ["v=spf1 -all"] for n in range(11)}

    result = await spf(f"v=spf1 {includes} -all", txt=txt)

    (finding,) = result.findings
    assert finding.code == "spf_too_many_lookups"
    assert finding.message == (
        "SPF needs 11 DNS lookups; receivers stop at 10 and treat the record as a permanent error."
    )
    assert finding.detail == {"lookups": 11, "void_lookups": 0}


async def test_spf_ten_lookups_is_within_the_limit() -> None:
    includes = " ".join(f"include:s{n}.example.net" for n in range(10))
    txt = {f"s{n}.example.net": ["v=spf1 -all"] for n in range(10)}

    result = await spf(f"v=spf1 {includes} -all", txt=txt)

    assert result.findings == []
    assert result.lookups == 10


async def test_spf_too_many_void_lookups() -> None:
    result = await spf("v=spf1 a:a.example.net a:b.example.net mx:c.example.net -all")

    (finding,) = result.findings
    assert finding.code == "spf_too_many_void_lookups"
    assert finding.detail == {"lookups": 3, "void_lookups": 3}


async def test_spf_macros_are_counted_but_not_followed() -> None:
    resolver = FakeResolver(
        txt={"example.com": ["v=spf1 exists:%{i}._ip.example.net include:%{d}.example.net -all"]}
    )

    result = await check_spf("example.com", resolver)

    assert result.findings == []
    assert (result.lookups, result.void_lookups) == (2, 0)
    assert resolver.queries == [("txt", "example.com")]


async def test_spf_ptr_is_deprecated() -> None:
    result = await spf("v=spf1 ptr -all")

    assert codes(result.findings) == ["spf_ptr"]
    assert result.lookups == 1


async def test_spf_include_loop() -> None:
    result = await spf(
        "v=spf1 include:a.example.net -all",
        txt={"a.example.net": ["v=spf1 include:example.com -all"]},
    )

    (finding,) = result.findings
    assert finding.code == "spf_include_loop"
    assert finding.detail == {"chain": ["example.com", "a.example.net", "example.com"]}


async def test_spf_include_of_a_domain_with_several_records() -> None:
    result = await spf(
        "v=spf1 include:a.example.net -all",
        txt={"a.example.net": ["v=spf1 -all", "v=spf1 ~all"]},
    )

    assert codes(result.findings) == ["spf_include_broken"]
    assert "2 SPF records" in result.findings[0].message
    assert result.void_lookups == 0


async def test_spf_unknown_mechanism() -> None:
    result = await spf("v=spf1 ip5:192.0.2.1 -all")

    (finding,) = result.findings
    assert finding.code == "spf_syntax_error"
    assert finding.detail == {"term": "ip5:192.0.2.1", "domain": "example.com"}


async def test_spf_stops_following_a_runaway_chain() -> None:
    txt = {f"s{n}.example.net": [f"v=spf1 include:s{n + 1}.example.net -all"] for n in range(100)}
    resolver = FakeResolver(txt={"example.com": ["v=spf1 include:s0.example.net -all"], **txt})

    result = await check_spf("example.com", resolver)

    assert result.lookups == dns_checks.SPF_FOLLOW_CAP + 1
    assert len(resolver.queries) == dns_checks.SPF_FOLLOW_CAP + 1
    assert codes(result.findings) == ["spf_too_many_lookups"]


# --- DKIM ------------------------------------------------------------------------------------


async def dkim(records: dict[str, str]) -> dns_checks.DkimResult:
    """Check example.com's selectors with ``records`` published for some of them."""
    txt = {f"{selector}._domainkey.example.com": [record] for selector, record in records.items()}
    return await check_dkim("example.com", ["s1", "s1", *records], FakeResolver(txt=txt))


async def test_dkim_missing_selector() -> None:
    result = await dkim({})

    assert result.records == {"s1": None}
    (finding,) = result.findings
    assert (finding.code, finding.severity) == ("dkim_missing", "warning")
    assert "s1._domainkey.example.com" in finding.message


@pytest.mark.parametrize(
    ("record", "code", "severity"),
    [
        ("v=DKIM1; p=", "dkim_revoked", "info"),
        ("v=DKIM1; k=rsa", "dkim_syntax_error", "warning"),
        ("not a key", "dkim_syntax_error", "warning"),
        ("v=DKIM1; k=dsa; p=AAAA", "dkim_key_type_unknown", "warning"),
        ("v=DKIM1; p=not-base64!", "dkim_key_invalid", "problem"),
        ("v=DKIM1; p=AAAA", "dkim_key_invalid", "problem"),
    ],
)
async def test_dkim_record_problems(record: str, code: str, severity: str) -> None:
    result = await dkim({"s2": record})

    assert result.records["s2"] == record
    assert [(f.code, f.severity) for f in by_selector(result.findings, "s2")] == [(code, severity)]


def by_selector(findings: list[Finding], selector: str) -> list[Finding]:
    """The findings about ``selector``."""
    return [f for f in findings if f.detail and f.detail.get("selector") == selector]


async def test_dkim_non_rsa_key_under_rsa_type_is_invalid() -> None:
    der = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )

    result = await dkim({"s2": f"v=DKIM1; p={base64.b64encode(der).decode()}"})

    assert codes(by_selector(result.findings, "s2")) == ["dkim_key_invalid"]


@pytest.mark.parametrize(
    ("bits", "expected"),
    [(768, ["dkim_key_weak"]), (1024, ["dkim_key_short"]), (2048, [])],
)
async def test_dkim_rsa_key_sizes(bits: int, expected: list[str]) -> None:
    key = rsa_key(bits)
    # Long keys are split into several strings, which can leave spaces inside p=.
    record = f"v=DKIM1; k=RSA; p={key[:40]} {key[40:]}"

    result = await dkim({"s2": record})

    found = by_selector(result.findings, "s2")
    assert codes(found) == expected
    if found:
        assert found[0].detail == {"selector": "s2", "bits": bits}


async def test_dkim_ed25519_key_is_fine() -> None:
    result = await dkim(
        {"s2": "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}
    )

    assert by_selector(result.findings, "s2") == []


# --- MX, MTA-STS, TLS-RPT --------------------------------------------------------------------


async def test_mail_extras_all_present() -> None:
    resolver = FakeResolver(
        txt={
            "_mta-sts.example.com": ["unrelated", "v=STSv1; id=20260101"],
            "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
        },
        mx={"example.com": ["mx.example.com"]},
    )

    result = await check_mail_extras("example.com", resolver)

    assert result.findings == []
    assert result.mx == ["mx.example.com"]
    assert result.mta_sts == "v=STSv1; id=20260101"
    assert result.tls_rpt == "v=TLSRPTv1; rua=mailto:tls@example.com"


async def test_mail_extras_absent() -> None:
    resolver = FakeResolver(txt={"example.com": ["v=spf1  -ALL"]})

    result = await check_mail_extras("example.com", resolver)

    assert codes(result.findings) == ["mx_missing", "mta_sts_missing", "tls_rpt_missing"]
    assert (result.mta_sts, result.tls_rpt) == (None, None)


@pytest.mark.parametrize(
    "txt", [[], ["v=spf1 include:_spf.example.net ~all"], ["v=spf1 -all", "v=spf1 -all"]]
)
async def test_domain_without_mail_should_say_it_sends_none(txt: list[str]) -> None:
    resolver = FakeResolver(txt={"example.com": txt}, mx={"example.com": ["."]})

    result = await check_mail_extras("example.com", resolver)

    assert codes(result.findings)[:2] == ["mx_missing", "no_mail_spf_not_strict"]
    assert result.mx == ["."]


# --- The whole domain ------------------------------------------------------------------------


def full_zone(**overrides: list[str]) -> dict[str, list[str]]:
    """TXT records of a well-configured example.com, with ``overrides`` replacing some."""
    zone = {
        "_dmarc.example.com": [GOOD_DMARC],
        "example.com": ["v=spf1 mx -all"],
        "s1._domainkey.example.com": [f"v=DKIM1; p={rsa_key(2048)}"],
        "_mta-sts.example.com": ["v=STSv1; id=1"],
        "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
    }
    return zone | overrides


async def test_check_domain_gathers_records_and_sorts_findings() -> None:
    zone = full_zone(
        **{"example.com": ["v=spf1 mx ~all"], "_dmarc.example.com": ["v=DMARC1; p=none"]}
    )
    resolver = FakeResolver(txt=zone, mx={"example.com": ["mx.example.com"]})

    result = await check_domain("Example.COM.", ["s1", "gone"], resolver)

    assert result.domain == "example.com"
    assert result.dmarc_record == "v=DMARC1; p=none"
    assert result.dmarc_inherited_from is None
    assert result.spf_record == "v=spf1 mx ~all"
    assert result.spf_lookups == 1
    assert result.dkim == {"gone": None, "s1": zone["s1._domainkey.example.com"][0]}
    assert result.mx == ["mx.example.com"]
    assert result.mta_sts == "v=STSv1; id=1"
    assert result.tls_rpt.startswith("v=TLSRPTv1")
    assert result.failed_checks == []
    assert codes(result.findings) == [
        "dmarc_no_rua",
        "dmarc_policy_none",
        "dkim_missing",
        "dmarc_np_missing",
        "spf_softfail_all",
    ]
    assert [f.check for f in result.findings] == ["dmarc", "dmarc", "dkim", "dmarc", "spf"]


@pytest.mark.parametrize(
    ("failing", "check"),
    [
        ("_dmarc.example.com", "dmarc"),
        ("example.com", "spf"),
        ("s1._domainkey.example.com", "dkim"),
        ("_mta-sts.example.com", "mail"),
    ],
)
async def test_check_domain_turns_a_failed_lookup_into_a_finding(failing: str, check: str) -> None:
    resolver = FakeResolver(
        txt=full_zone(), mx={"example.com": ["mx.example.com"]}, failing=frozenset({failing})
    )

    result = await check_domain("example.com", ["s1"], resolver)

    # SPF and the no-mail check both read example.com's TXT records.
    expected = {"spf", "mail"} if check == "spf" else {check}
    assert set(result.failed_checks) == expected
    assert {f.detail["check"] for f in result.findings} == expected
    assert all(f.code == "dns_lookup_failed" for f in result.findings)
    assert all(f.severity == "warning" for f in result.findings)
    stored = DomainCheck.from_dict(result.to_dict())
    assert stored == result


async def test_check_domain_round_trips_through_json() -> None:
    resolver = FakeResolver(txt=full_zone(**{"_dmarc.example.com": []}))
    result = await check_domain("example.com", ["s1"], resolver)

    assert DomainCheck.from_dict(json.loads(json.dumps(result.to_dict()))) == result
    assert codes(result.findings) == ["dmarc_missing", "mx_missing", "no_mail_spf_not_strict"]


def test_domain_check_from_a_minimal_dict() -> None:
    assert DomainCheck.from_dict({"domain": "example.com"}) == DomainCheck("example.com")


# --- Changes between checks ------------------------------------------------------------------


def snapshot(**fields: object) -> DomainCheck:
    """A stored check of example.com with a reject policy, an SPF record and one DKIM key."""
    defaults: dict[str, object] = {
        "dmarc_record": GOOD_DMARC,
        "spf_record": "v=spf1 mx -all",
        "dkim": {"s1": "v=DKIM1; p=AAAA"},
    }
    return DomainCheck("example.com", **(defaults | fields))


def test_diff_without_a_previous_check() -> None:
    assert diff_checks(None, snapshot()) == []


def test_diff_of_identical_checks() -> None:
    assert diff_checks(snapshot().to_dict(), snapshot()) == []


def test_diff_reports_each_changed_record() -> None:
    previous = snapshot(dkim={"s1": "v=DKIM1; p=AAAA", "old": "v=DKIM1; p=BBBB"})
    current = snapshot(
        dmarc_record=GOOD_DMARC + "; adkim=s",
        spf_record=None,
        dkim={"s1": None, "new": "v=DKIM1; p=CCCC"},
    )

    findings = diff_checks(previous, current)

    assert [(f.code, f.severity) for f in findings] == [
        ("dmarc_changed", "info"),
        ("spf_changed", "info"),
        ("dkim_selector_changed", "info"),
    ]
    assert findings[1].message == "The SPF record changed from 'v=spf1 mx -all' to nothing."
    assert findings[2].message == (
        "The key of DKIM selector s1 changed from an invalid RSA key to no record."
    )
    assert findings[2].detail == {"selector": "s1", "previous": "v=DKIM1; p=AAAA", "current": None}


@pytest.fixture(scope="module")
def keys() -> dict[int, str]:
    """RSA keys by size, two of 2048 bits."""
    return {1024: rsa_key(1024), 2048: rsa_key(2048), 2049: rsa_key(2048)}


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("p={k2048}", "p={k2049}", "was replaced with another: a 2048-bit RSA key."),
        ("p={k1024}", "p={k2048}", "changed from a 1024-bit RSA key to a 2048-bit RSA key."),
        ("p={k2048}", "v=DKIM1; p=", "changed from a 2048-bit RSA key to a revoked key."),
        (None, "k=ed25519; p=AAAA", "changed from no record to an Ed25519 key."),
        ("p={k2048}", "k=dsa; p=AAAA", "changed from a 2048-bit RSA key to a key of type k=dsa."),
        ("v=DKIM1; k=rsa", "not a key", "was replaced with another: a record without a key."),
    ],
)
def test_diff_names_how_a_dkim_key_changed_without_its_record(
    keys: dict[int, str], old: str | None, new: str, message: str
) -> None:
    def fill(record: str | None) -> str | None:
        """Put the keys into a record template."""
        return None if record is None else record.format(**{f"k{b}": k for b, k in keys.items()})

    previous, current = snapshot(dkim={"s1": fill(old)}), snapshot(dkim={"s1": fill(new)})

    (finding,) = diff_checks(previous, current)

    assert finding.message == f"The key of DKIM selector s1 {message}"
    assert len(finding.message) < 100
    assert finding.detail == {"selector": "s1", "previous": fill(old), "current": fill(new)}


def test_a_long_key_type_is_cut_in_the_message() -> None:
    previous = snapshot(dkim={"s1": "k=ed25519; p=AAAA"})
    current = snapshot(dkim={"s1": "k=" + "x" * 500 + "; p=AAAA"})

    (finding,) = diff_checks(previous, current)

    assert finding.message.endswith(f"to a key of type k={'x' * 20}.")


def test_diff_dmarc_added_is_informational() -> None:
    (finding,) = diff_checks(snapshot(dmarc_record=None), snapshot())

    assert (finding.code, finding.severity) == ("dmarc_changed", "info")
    assert finding.message.startswith("The DMARC record changed from nothing to 'v=DMARC1")


@pytest.mark.parametrize(
    ("record", "after"),
    [
        ("v=DMARC1; p=quarantine; rua=mailto:d@example.com", "quarantine"),
        (None, "none"),
        ("v=DMARC1; p=whatever", "none"),
    ],
)
def test_diff_policy_weakening_is_a_problem(record: str | None, after: str) -> None:
    (finding,) = diff_checks(snapshot(), snapshot(dmarc_record=record))

    assert (finding.code, finding.severity) == ("dmarc_policy_weakened", "problem")
    assert finding.detail["previous_policy"] == "reject"
    assert finding.detail["current_policy"] == after
    assert f"from reject to {after}" in finding.message


def test_diff_skips_checks_that_failed() -> None:
    previous = snapshot(failed_checks=["dmarc"])
    current = snapshot(dmarc_record=None, spf_record=None, dkim={"s1": None}, failed_checks=["spf"])
    current.failed_checks.append("dkim")

    assert diff_checks(previous, current) == []


def test_diff_compares_a_part_carried_through_an_outage_with_what_was_carried() -> None:
    during = snapshot(failed_checks=["dmarc"], carried={"dmarc": "2026-03-01T00:00:00+00:00"})
    weakened = snapshot(dmarc_record="v=DMARC1; p=none")

    (finding,) = diff_checks(during.to_dict(), weakened)

    assert finding.code == "dmarc_policy_weakened"


# --- Carrying parts forward through an outage ------------------------------------------------

THEN = "2026-03-01T00:00:00+00:00"


def a_finding(code: str, check: str | None) -> Finding:
    """A warning with ``code`` found by the part ``check``."""
    return Finding(code, "warning", f"{code} happened", check=check)


def outage(*parts: str) -> DomainCheck:
    """A check of example.com in which ``parts`` failed and found nothing else."""
    return DomainCheck(
        "example.com",
        failed_checks=list(parts),
        findings=[
            Finding("dns_lookup_failed", "warning", "failed", {"check": p}, check=p) for p in parts
        ],
    )


def test_nothing_is_carried_without_a_previous_check() -> None:
    current = outage("dmarc")
    assert carry_forward(current, None, THEN) == outage("dmarc")


def test_each_failed_part_takes_its_records_and_findings_from_the_previous_check() -> None:
    previous = DomainCheck(
        "example.com",
        dmarc_record=GOOD_DMARC,
        dmarc_inherited_from="parent.example",
        spf_record="v=spf1 -all",
        spf_lookups=0,
        dkim={"s1": "v=DKIM1; p=AAAA"},
        mx=["mx.example.com"],
        mta_sts="v=STSv1; id=1",
        tls_rpt="v=TLSRPTv1; rua=mailto:t@example.com",
        findings=[
            a_finding("dmarc_np_missing", "dmarc"),
            a_finding("spf_x", "spf"),
            a_finding("dkim_x", "dkim"),
            a_finding("mx_missing", "mail"),
        ],
    )

    merged = carry_forward(outage("dmarc", "dkim", "mail"), previous.to_dict(), THEN)

    assert (merged.dmarc_record, merged.dmarc_inherited_from) == (GOOD_DMARC, "parent.example")
    assert merged.dkim == {"s1": "v=DKIM1; p=AAAA"}
    assert (merged.mx, merged.mta_sts, merged.tls_rpt) == (
        ["mx.example.com"],
        "v=STSv1; id=1",
        "v=TLSRPTv1; rua=mailto:t@example.com",
    )
    assert (merged.spf_record, merged.spf_lookups) == (None, None)
    assert sorted(codes(merged.findings)) == sorted(
        ["dns_lookup_failed"] * 3 + ["dmarc_np_missing", "dkim_x", "mx_missing"]
    )
    assert merged.carried == {"dmarc": THEN, "dkim": THEN, "mail": THEN}
    assert merged.failed_checks == ["dmarc", "dkim", "mail"]


def test_a_part_carried_into_the_previous_check_keeps_its_original_date() -> None:
    previous = DomainCheck(
        "example.com",
        dmarc_record=GOOD_DMARC,
        failed_checks=["dmarc"],
        carried={"dmarc": "2026-02-01T00:00:00+00:00"},
        findings=[
            Finding("dns_lookup_failed", "warning", "failed", {"check": "dmarc"}, check="dmarc"),
            a_finding("dmarc_np_missing", "dmarc"),
        ],
    )

    merged = carry_forward(outage("dmarc"), previous, THEN)

    assert merged.dmarc_record == GOOD_DMARC
    assert merged.carried == {"dmarc": "2026-02-01T00:00:00+00:00"}
    assert codes(merged.findings).count("dns_lookup_failed") == 1


def test_a_part_that_failed_before_without_a_record_carries_nothing() -> None:
    previous = outage("spf")

    merged = carry_forward(outage("spf"), previous, THEN)

    assert merged.carried == {}
    assert codes(merged.findings) == ["dns_lookup_failed"]


@pytest.mark.parametrize(
    ("code", "part"),
    [
        ("dmarc_policy_none", "dmarc"),
        ("spf_softfail_all", "spf"),
        ("dkim_key_weak", "dkim"),
        ("no_mail_spf_not_strict", "mail"),
        ("mta_sts_missing", "mail"),
    ],
)
def test_findings_stored_without_their_part_are_told_by_their_code(code: str, part: str) -> None:
    previous = {"domain": "example.com", "findings": [a_finding(code, None).to_dict()]}
    assert "check" not in previous["findings"][0]

    for failed in ("dmarc", "spf", "dkim", "mail"):
        merged = carry_forward(outage(failed), previous, THEN)
        assert (code in codes(merged.findings)) == (failed == part)


def test_a_findings_part_round_trips_through_its_dict() -> None:
    finding = a_finding("spf_x", "spf")
    assert finding.to_dict()["check"] == "spf"
    assert Finding.from_dict(finding.to_dict()) == finding
