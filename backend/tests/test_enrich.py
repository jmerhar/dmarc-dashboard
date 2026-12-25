"""Source address enrichment: the offline geo databases, their monthly refresh, and reverse DNS.

The MMDB files are written by the small writer below rather than kept as binary fixtures, so a
test states the records it reads and can build broken or unusual databases as easily as good
ones. It implements the subset of the MaxMind DB format (https://maxmind.github.io/MaxMind-DB/)
the reader needs: an IPv6 search tree with 24-bit records, IPv4 networks under ``::/96``, and
maps, arrays, strings, booleans and unsigned integers in the data section.

DNS is answered by a fake resolver, or, for the dnspython adapter, by a stub server on loopback.
No test reaches the network.
"""

from __future__ import annotations

import asyncio
import gzip
import ipaddress
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import date
from pathlib import Path
from typing import Any

import dns.asyncresolver
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest

from dmarc_dashboard import enrich
from dmarc_dashboard.enrich import (
    ASN_FILE,
    COUNTRY_FILE,
    DnsLookupError,
    DnsResolver,
    GeoDatabase,
    GeoRefresh,
    HttpxGet,
    IpGeo,
    IpInfo,
    ReverseName,
    enrich_ip,
    enrich_many,
    refresh_geo_databases,
    reverse_name,
)

pytestmark = pytest.mark.usefixtures("no_network")

# --- A minimal MMDB writer ----------------------------------------------------------------------

_METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
_RECORD_BYTES = 3


class _Uint(int):
    """An unsigned integer written with a given MMDB type (5 uint16, 6 uint32, 9 uint64)."""

    def __new__(cls, value: int, type_: int = 6) -> _Uint:
        """Wrap ``value`` to be written as ``type_``."""
        instance = super().__new__(cls, value)
        instance.type_ = type_  # type: ignore[attr-defined]
        return instance


def _control(type_: int, size: int) -> bytes:
    """The control byte(s) of a field of ``type_`` and ``size``."""
    if size < 29:
        first, extra = size, b""
    elif size < 285:
        first, extra = 29, bytes([size - 29])
    elif size < 65821:
        first, extra = 30, (size - 285).to_bytes(2, "big")
    else:
        first, extra = 31, (size - 65821).to_bytes(3, "big")
    if type_ <= 7:
        return bytes([(type_ << 5) | first]) + extra
    return bytes([first, type_ - 7]) + extra


def _encode(value: Any) -> bytes:
    """``value`` in the MMDB data section encoding."""
    if isinstance(value, bool):
        return _control(14, int(value))
    if isinstance(value, int):
        type_ = getattr(value, "type_", 6)
        payload = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return _control(type_, len(payload)) + payload
    if isinstance(value, str):
        payload = value.encode()
        return _control(2, len(payload)) + payload
    if isinstance(value, dict):
        body = b"".join(_encode(key) + _encode(item) for key, item in value.items())
        return _control(7, len(value)) + body
    assert isinstance(value, list)
    return _control(11, len(value)) + b"".join(map(_encode, value))


class _Node:
    """A search tree node; each child is a node, a record to return, or None (no data)."""

    def __init__(self, children: list[Any] | None = None) -> None:
        """A node with ``children``, by default none."""
        self.children: list[Any] = children if children is not None else [None, None]


class _Leaf:
    """A record at the end of a tree path."""

    def __init__(self, record: Any) -> None:
        """Hold ``record``."""
        self.record = record


def write_mmdb(path: Path, entries: dict[str, Any], database_type: str = "Test") -> Path:
    """Write an IPv6 MMDB file mapping each network in ``entries`` to its record."""
    root = _Node()
    for text, record in entries.items():
        network = ipaddress.ip_network(text)
        value, length = int(network.network_address), network.prefixlen
        if network.version == 4:
            length += 96
        node = root
        for depth in range(length):
            # An IPv4 network's value has its top 96 bits clear, which places it under ::/96.
            bit = (value >> (127 - depth)) & 1
            if depth == length - 1:
                node.children[bit] = _Leaf(record)
                break
            child = node.children[bit]
            if not isinstance(child, _Node):
                child = node.children[bit] = _Node([child, child])
            node = child

    nodes: list[_Node] = [root]
    for node in nodes:
        nodes.extend(child for child in node.children if isinstance(child, _Node))
    index = {id(node): number for number, node in enumerate(nodes)}

    data = bytearray()
    offsets: dict[int, int] = {}

    def record_value(child: Any) -> int:
        """The tree record pointing at ``child``."""
        if child is None:
            return len(nodes)
        if isinstance(child, _Node):
            return index[id(child)]
        if id(child) not in offsets:
            offsets[id(child)] = len(data)
            data.extend(_encode(child.record))
        return len(nodes) + 16 + offsets[id(child)]

    tree = bytearray()
    for node in nodes:
        for child in node.children:
            tree.extend(record_value(child).to_bytes(_RECORD_BYTES, "big"))
    metadata = {
        "binary_format_major_version": _Uint(2, 5),
        "binary_format_minor_version": _Uint(0, 5),
        "build_epoch": _Uint(1_700_000_000, 9),
        "database_type": database_type,
        "description": {"en": "test fixture"},
        "ip_version": _Uint(6, 5),
        "languages": ["en"],
        "node_count": _Uint(len(nodes), 6),
        "record_size": _Uint(_RECORD_BYTES * 8, 5),
    }
    path.write_bytes(bytes(tree) + bytes(16) + bytes(data) + _METADATA_MARKER + _encode(metadata))
    return path


COUNTRY_ENTRIES: dict[str, Any] = {
    # Lower case, to show the code is upper-cased.
    "192.0.2.0/24": {"country": {"iso_code": "nl", "is_in_european_union": True}},
    "2001:db8::/32": {"country": {"iso_code": "PT"}},
    "198.51.100.0/24": {"country": "not a map"},
    "203.0.113.0/25": "not a map at all",
    "203.0.113.128/25": {"country": {"iso_code": 7}},
}
ASN_ENTRIES: dict[str, Any] = {
    "192.0.2.0/24": {
        "autonomous_system_number": 64496,
        "autonomous_system_organization": "Example Networks",
    },
    "2001:db8::/32": {"autonomous_system_number": 64497, "autonomous_system_organization": ""},
    "198.51.100.0/24": {"autonomous_system_number": "64498"},
}


@pytest.fixture
def geo_dir(tmp_path: Path) -> Path:
    """A directory holding both databases."""
    directory = tmp_path / "geo"
    directory.mkdir()
    write_mmdb(directory / COUNTRY_FILE, COUNTRY_ENTRIES, "DBIP-Country-Lite")
    write_mmdb(directory / ASN_FILE, ASN_ENTRIES, "DBIP-ASN-Lite (compat=GeoLite2-ASN)")
    return directory


# --- GeoDatabase --------------------------------------------------------------------------------


def test_lookup_reads_country_and_asn(geo_dir: Path) -> None:
    """Both databases answer for an IPv4 address, and the country code is upper-cased."""
    with GeoDatabase(geo_dir) as geo:
        assert geo.available
        assert geo.lookup("192.0.2.10") == IpGeo("NL", 64496, "Example Networks")


def test_lookup_reads_ipv6_and_drops_an_empty_organisation(geo_dir: Path) -> None:
    """IPv6 addresses are looked up too; an empty organisation is no organisation."""
    with GeoDatabase(geo_dir) as geo:
        assert geo.lookup("2001:db8:1::25") == IpGeo("PT", 64497, None)


def test_lookup_of_an_unknown_address_is_empty(geo_dir: Path) -> None:
    """An address in neither database has no fields."""
    with GeoDatabase(geo_dir) as geo:
        assert geo.lookup("10.1.2.3") == IpGeo()


@pytest.mark.parametrize("ip", ["198.51.100.7", "203.0.113.5", "203.0.113.200"])
def test_lookup_ignores_records_of_the_wrong_shape(geo_dir: Path, ip: str) -> None:
    """A country that is not a map, a record that is not one, or a non-string code are None."""
    with GeoDatabase(geo_dir) as geo:
        found = geo.lookup(ip)
    assert found.country is None
    assert found.asn is None


def test_lookup_of_something_that_is_not_an_address_is_empty(geo_dir: Path) -> None:
    """The reader's ValueError for a malformed address becomes an empty result."""
    with GeoDatabase(geo_dir) as geo:
        assert geo.lookup("not-an-ip") == IpGeo()


def test_missing_files_leave_every_field_empty(tmp_path: Path) -> None:
    """Without the databases, enrichment is simply unavailable."""
    with GeoDatabase(tmp_path) as geo:
        assert not geo.available
        assert geo.lookup("192.0.2.10") == IpGeo()


@pytest.mark.parametrize("content", [b"", b"this is not a database at all, not even close"])
def test_a_corrupt_file_is_logged_and_treated_as_missing(
    geo_dir: Path, content: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    """An unreadable country file is skipped with a warning; the ASN file still answers."""
    (geo_dir / COUNTRY_FILE).write_bytes(content)
    with caplog.at_level(logging.WARNING, logger="dmarc_dashboard.enrich"):
        geo = GeoDatabase(geo_dir)
    assert "unreadable geo database" in caplog.text
    assert geo.available
    assert geo.lookup("192.0.2.10") == IpGeo(None, 64496, "Example Networks")
    geo.close()


def test_a_lookup_failing_inside_the_database_is_logged_and_empty(
    geo_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A database that breaks during a lookup gives no answer instead of an error."""

    class Broken:
        """A reader whose data section is damaged."""

        def get(self, ip: str) -> None:
            """Fail the way a damaged database does."""
            raise enrich.maxminddb.InvalidDatabaseError("damaged")

        def close(self) -> None:
            """Nothing to release."""

    geo = GeoDatabase(geo_dir)
    geo._country.close()
    geo._country = Broken()
    with caplog.at_level(logging.WARNING, logger="dmarc_dashboard.enrich"):
        assert geo.lookup("192.0.2.10") == IpGeo(None, 64496, "Example Networks")
    assert "lookup of 192.0.2.10 failed" in caplog.text
    geo.close()


def test_close_releases_both_files_and_can_be_repeated(geo_dir: Path) -> None:
    """After closing, lookups are empty and closing again is harmless."""
    geo = GeoDatabase(geo_dir)
    geo.close()
    geo.close()
    assert not geo.available
    assert geo.lookup("192.0.2.10") == IpGeo()


# --- refresh_geo_databases ----------------------------------------------------------------------


def _release(tmp_path: Path, entries: dict[str, Any], name: str) -> bytes:
    """A gzipped database, as DB-IP publishes them."""
    return gzip.compress(write_mmdb(tmp_path / f"{name}.mmdb", entries).read_bytes())


class FakeHttp:
    """An :data:`enrich.HttpGet` serving a fixed set of URLs and recording each request."""

    def __init__(self, bodies: dict[str, bytes], error: Exception | None = None) -> None:
        """Serve ``bodies`` by URL, 404 for the rest; raise ``error`` instead, if given."""
        self.bodies = bodies
        self.error = error
        self.requested: list[str] = []

    async def __call__(self, url: str) -> bytes | None:
        """Answer one request."""
        self.requested.append(url)
        if self.error is not None:
            raise self.error
        return self.bodies.get(url)


def _url(kind: str, month: str) -> str:
    """DB-IP's URL for one release."""
    return f"https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"


@pytest.fixture
def releases(tmp_path: Path) -> dict[str, bytes]:
    """The December and November 2026 releases of both databases."""
    built = tmp_path / "built"
    built.mkdir()
    december_country = _release(built, {"192.0.2.0/24": {"country": {"iso_code": "DE"}}}, "c12")
    november_country = _release(built, {"192.0.2.0/24": {"country": {"iso_code": "FR"}}}, "c11")
    asn = _release(built, ASN_ENTRIES, "asn")
    return {
        _url("country", "2026-12"): december_country,
        _url("asn", "2026-12"): asn,
        _url("country", "2026-11"): november_country,
        _url("asn", "2026-11"): asn,
    }


async def test_refresh_installs_this_months_releases(
    tmp_path: Path, releases: dict[str, bytes]
) -> None:
    """Both files are downloaded, unpacked, installed and their month recorded."""
    directory = tmp_path / "data" / "geo"
    http = FakeHttp(releases)
    result = await refresh_geo_databases(directory, http_get=http, today=date(2026, 12, 25))
    assert result == [
        GeoRefresh("country", "2026-12", "updated"),
        GeoRefresh("asn", "2026-12", "updated"),
    ]
    assert http.requested == [_url("country", "2026-12"), _url("asn", "2026-12")]
    assert (directory / f"{COUNTRY_FILE}.month").read_text() == "2026-12\n"
    with GeoDatabase(directory) as geo:
        assert geo.lookup("192.0.2.1") == IpGeo("DE", 64496, "Example Networks")
    assert sorted(path.name for path in directory.iterdir()) == sorted(
        [COUNTRY_FILE, ASN_FILE, f"{COUNTRY_FILE}.month", f"{ASN_FILE}.month"]
    )


async def test_refresh_skips_files_that_are_already_this_months(
    tmp_path: Path, releases: dict[str, bytes]
) -> None:
    """A second refresh in the same month downloads nothing."""
    await refresh_geo_databases(tmp_path, http_get=FakeHttp(releases), today=date(2026, 12, 1))
    http = FakeHttp(releases)
    result = await refresh_geo_databases(tmp_path, http_get=http, today=date(2026, 12, 31))
    assert [entry.status for entry in result] == ["current", "current"]
    assert http.requested == []


async def test_refresh_falls_back_to_last_month_until_this_months_is_published(
    tmp_path: Path, releases: dict[str, bytes]
) -> None:
    """Early in January, December's release is the newest; the year rolls back with the month."""
    december = {url: body for url, body in releases.items() if "2026-12" in url}
    http = FakeHttp(december)
    result = await refresh_geo_databases(tmp_path, http_get=http, today=date(2027, 1, 2))
    assert result[0] == GeoRefresh("country", "2026-12", "updated")
    assert http.requested[:2] == [_url("country", "2027-01"), _url("country", "2026-12")]

    # Last month's release is on disk and this month's is still missing: nothing to fetch.
    again = FakeHttp(december)
    result = await refresh_geo_databases(tmp_path, http_get=again, today=date(2027, 1, 3))
    assert result[0] == GeoRefresh("country", "2026-12", "current")
    assert again.requested == [_url("country", "2027-01"), _url("asn", "2027-01")]


async def test_refresh_replaces_last_months_file_once_this_months_appears(
    tmp_path: Path, releases: dict[str, bytes]
) -> None:
    """A file holding an older release is replaced, and lookups see the new data."""
    november = {url: body for url, body in releases.items() if "2026-11" in url}
    await refresh_geo_databases(tmp_path, http_get=FakeHttp(november), today=date(2026, 12, 1))
    with GeoDatabase(tmp_path) as geo:
        assert geo.lookup("192.0.2.1").country == "FR"
    result = await refresh_geo_databases(
        tmp_path, http_get=FakeHttp(releases), today=date(2026, 12, 2)
    )
    assert result[0] == GeoRefresh("country", "2026-12", "updated")
    with GeoDatabase(tmp_path) as geo:
        assert geo.lookup("192.0.2.1").country == "DE"


async def test_refresh_reports_nothing_published(tmp_path: Path) -> None:
    """With neither month published and nothing on disk, the database is unavailable."""
    result = await refresh_geo_databases(tmp_path, http_get=FakeHttp({}), today=date(2026, 12, 1))
    assert result == [
        GeoRefresh("country", None, "unavailable"),
        GeoRefresh("asn", None, "unavailable"),
    ]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"not gzip", "Not a gzipped file"),
        (gzip.compress(b"gzipped, but not a database"), "Could not update"),
        (gzip.compress(b"x" * 2048), "larger than 1024 bytes"),
    ],
)
async def test_a_bad_download_keeps_the_installed_file(
    tmp_path: Path,
    releases: dict[str, bytes],
    body: bytes,
    message: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A body that is not gzip, not a database, or too large leaves the old file in place."""
    november = {url: data for url, data in releases.items() if "2026-11" in url}
    await refresh_geo_databases(tmp_path, http_get=FakeHttp(november), today=date(2026, 12, 1))
    before = (tmp_path / COUNTRY_FILE).read_bytes()
    bad = FakeHttp({_url("country", "2026-12"): body, _url("asn", "2026-12"): body})
    with caplog.at_level(logging.WARNING, logger="dmarc_dashboard.enrich"):
        result = await refresh_geo_databases(
            tmp_path, http_get=bad, today=date(2026, 12, 2), max_bytes=1024
        )
    assert result[0] == GeoRefresh("country", "2026-11", "failed")
    assert message in caplog.text
    assert (tmp_path / COUNTRY_FILE).read_bytes() == before
    assert (tmp_path / f"{COUNTRY_FILE}.month").read_text() == "2026-11\n"
    assert not [path for path in tmp_path.iterdir() if path.suffix == ".tmp"]


async def test_a_failed_request_keeps_the_installed_file(tmp_path: Path) -> None:
    """A network error is reported as a failure without touching the directory."""
    http = FakeHttp({}, error=httpx.ConnectError("unreachable"))
    result = await refresh_geo_databases(tmp_path, http_get=http, today=date(2026, 12, 2))
    assert result == [GeoRefresh("country", None, "failed"), GeoRefresh("asn", None, "failed")]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("sidecar", ["garbage", None])
async def test_a_file_whose_month_is_unknown_is_downloaded_again(
    tmp_path: Path, releases: dict[str, bytes], sidecar: str | None
) -> None:
    """A month record that is unreadable or missing does not count as current."""
    await refresh_geo_databases(tmp_path, http_get=FakeHttp(releases), today=date(2026, 12, 2))
    month_file = tmp_path / f"{COUNTRY_FILE}.month"
    if sidecar is None:
        month_file.unlink()
    else:
        month_file.write_text(sidecar)
    http = FakeHttp(releases)
    result = await refresh_geo_databases(tmp_path, http_get=http, today=date(2026, 12, 3))
    assert result[0] == GeoRefresh("country", "2026-12", "updated")
    assert http.requested == [_url("country", "2026-12")]


async def test_a_month_record_without_its_database_is_ignored(
    tmp_path: Path, releases: dict[str, bytes]
) -> None:
    """A deleted database is downloaded again even though its month file says it is current."""
    await refresh_geo_databases(tmp_path, http_get=FakeHttp(releases), today=date(2026, 12, 2))
    (tmp_path / ASN_FILE).unlink()
    http = FakeHttp(releases)
    result = await refresh_geo_databases(tmp_path, http_get=http, today=date(2026, 12, 3))
    assert result[1] == GeoRefresh("asn", "2026-12", "updated")
    assert http.requested == [_url("asn", "2026-12")]


async def test_refresh_defaults_to_httpx_and_today(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without injected collaborators, the real client is built and today's month is asked for."""
    http = FakeHttp({})
    monkeypatch.setattr(enrich, "HttpxGet", lambda: http)
    await refresh_geo_databases(tmp_path)
    assert http.requested[0] == _url("country", date.today().strftime("%Y-%m"))


# --- HttpxGet -----------------------------------------------------------------------------------


def _client(handler: Callable[[httpx.Request], httpx.Response], **kwargs: Any) -> HttpxGet:
    """An :class:`HttpxGet` whose requests ``handler`` answers."""
    return HttpxGet(transport=httpx.MockTransport(handler), **kwargs)


def _streamed(body: bytes, **kwargs: Any) -> httpx.Response:
    """A 200 response whose body arrives as a stream, as one from a server does."""
    return httpx.Response(200, stream=httpx.ByteStream(body), **kwargs)


async def test_httpx_get_returns_the_body_as_sent() -> None:
    """A gzip file labelled with a gzip Content-Encoding is returned still compressed."""
    archive = gzip.compress(b"database bytes")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Answer with a gzip file labelled as gzip-encoded."""
        seen.append(request)
        return _streamed(archive, headers={"Content-Encoding": "gzip"})

    assert await _client(handler)("https://geo.test/file.mmdb.gz") == archive
    assert seen[0].headers["Accept-Encoding"] == "identity"


async def test_httpx_get_follows_redirects() -> None:
    """A redirect to a mirror is followed."""

    def handler(request: httpx.Request) -> httpx.Response:
        """Redirect from the origin to the mirror."""
        if request.url.host == "geo.test":
            return httpx.Response(302, headers={"Location": "https://mirror.test/file"})
        return _streamed(b"body")

    assert await _client(handler)("https://geo.test/file") == b"body"


async def test_httpx_get_returns_none_for_a_missing_file() -> None:
    """404 means not published yet."""
    assert await _client(lambda _: httpx.Response(404))("https://geo.test/file") is None


async def test_httpx_get_raises_on_other_errors() -> None:
    """Any other error status is an exception."""
    with pytest.raises(httpx.HTTPStatusError):
        await _client(lambda _: httpx.Response(503))("https://geo.test/file")


async def test_httpx_get_refuses_an_oversized_body() -> None:
    """A body over the cap is abandoned."""
    get = _client(lambda _: _streamed(b"x" * 11), max_bytes=10)
    with pytest.raises(ValueError, match="larger than 10 bytes"):
        await get("https://geo.test/file")
    exact = _client(lambda _: _streamed(b"x" * 10), max_bytes=10)
    assert await exact("https://geo.test/file") == b"x" * 10


# --- reverse_name -------------------------------------------------------------------------------


class FakeResolver:
    """A :class:`enrich.Resolver` answering from dictionaries; a value that is an exception or
    an awaitable factory is raised or awaited instead."""

    def __init__(
        self,
        ptr: dict[str, Any] | None = None,
        forward: dict[tuple[str, bool], Any] | None = None,
    ) -> None:
        """Answer PTR questions from ``ptr`` and A/AAAA questions from ``forward``."""
        self._ptr = ptr or {}
        self._forward = forward or {}
        self.asked: list[tuple[str, ...]] = []

    @staticmethod
    async def _answer(value: Any) -> list[str]:
        """Turn a configured value into an answer."""
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return await value()
        return list(value)

    async def ptr(self, ip: str) -> list[str]:
        """The configured PTR names of ``ip``."""
        self.asked.append(("PTR", ip))
        return await self._answer(self._ptr.get(ip, []))

    async def addresses(self, name: str, *, ipv6: bool) -> list[str]:
        """The configured addresses of ``name``."""
        self.asked.append(("AAAA" if ipv6 else "A", name))
        return await self._answer(self._forward.get((name, ipv6), []))


def _hang(seconds: float = 10.0) -> Callable[[], Awaitable[list[str]]]:
    """An answer that takes ``seconds`` to arrive."""

    async def answer() -> list[str]:
        """Arrive after the delay, empty."""
        await asyncio.sleep(seconds)
        return []

    return answer


async def test_a_name_that_resolves_back_is_confirmed() -> None:
    """The PTR name is normalised, then confirmed by its A record."""
    resolver = FakeResolver(
        ptr={"192.0.2.1": ["Mail.Example.NET."]},
        forward={("mail.example.net", False): ["192.0.2.99", "192.0.2.1"]},
    )
    assert await reverse_name("192.0.2.1", resolver) == ReverseName("mail.example.net", True)
    assert resolver.asked == [("PTR", "192.0.2.1"), ("A", "mail.example.net")]


async def test_ipv6_is_confirmed_by_aaaa_however_the_address_is_written() -> None:
    """An IPv6 address is normalised for the question and compared as an address."""
    resolver = FakeResolver(
        ptr={"2001:db8::25": ["mx.example.org."]},
        forward={("mx.example.org", True): ["2001:0db8:0000::0025"]},
    )
    found = await reverse_name("2001:DB8:0:0::25", resolver)
    assert found == ReverseName("mx.example.org", True)


async def test_a_name_that_does_not_resolve_back_is_unconfirmed() -> None:
    """A PTR name pointing elsewhere is returned, marked unconfirmed."""
    resolver = FakeResolver(
        ptr={"192.0.2.1": ["claims.example.com."]},
        forward={("claims.example.com", False): ["198.51.100.1", "not an address"]},
    )
    assert await reverse_name("192.0.2.1", resolver) == ReverseName("claims.example.com", False)


async def test_the_first_confirmed_of_several_names_wins() -> None:
    """Names are tried in order, without repeats, until one confirms."""
    resolver = FakeResolver(
        ptr={"192.0.2.1": ["a.example.com.", "A.example.com", "b.example.com."]},
        forward={("b.example.com", False): ["192.0.2.1"]},
    )
    assert await reverse_name("192.0.2.1", resolver) == ReverseName("b.example.com", True)
    assert ("A", "a.example.com") in resolver.asked
    assert resolver.asked.count(("A", "a.example.com")) == 1


async def test_only_the_first_few_names_are_checked() -> None:
    """A name past MAX_PTR_NAMES is not asked about; the first name is returned unconfirmed."""
    names = [f"n{number}.example.com" for number in range(enrich.MAX_PTR_NAMES + 1)]
    resolver = FakeResolver(ptr={"192.0.2.1": names}, forward={(names[-1], False): ["192.0.2.1"]})
    assert await reverse_name("192.0.2.1", resolver) == ReverseName(names[0], False)
    assert ("A", names[-1]) not in resolver.asked


@pytest.mark.parametrize("answer", [[], [".", "  "]])
async def test_no_ptr_name_is_none(answer: list[str]) -> None:
    """No PTR record, or only empty names, is no name."""
    assert await reverse_name("192.0.2.1", FakeResolver(ptr={"192.0.2.1": answer})) is None


@pytest.mark.parametrize("answer", [DnsLookupError("SERVFAIL"), TimeoutError()])
async def test_a_failed_ptr_question_is_none(answer: Exception) -> None:
    """A PTR question that cannot be answered gives no name."""
    assert await reverse_name("192.0.2.1", FakeResolver(ptr={"192.0.2.1": answer})) is None


async def test_a_slow_ptr_answer_times_out() -> None:
    """A PTR answer slower than the timeout gives no name."""
    resolver = FakeResolver(ptr={"192.0.2.1": _hang()})
    assert await reverse_name("192.0.2.1", resolver, timeout=0.01) is None


async def test_a_failed_forward_question_moves_on_to_the_next_name() -> None:
    """A forward question that fails or times out does not confirm, but later names still can."""
    resolver = FakeResolver(
        ptr={"192.0.2.1": ["a.example.com", "b.example.com", "c.example.com"]},
        forward={
            ("a.example.com", False): DnsLookupError("SERVFAIL"),
            ("b.example.com", False): _hang(),
            ("c.example.com", False): ["192.0.2.1"],
        },
    )
    found = await reverse_name("192.0.2.1", resolver, timeout=0.01)
    assert found == ReverseName("c.example.com", True)


async def test_failed_forward_questions_leave_the_name_unconfirmed() -> None:
    """When no forward question can be answered, the first name is returned unconfirmed."""
    resolver = FakeResolver(
        ptr={"192.0.2.1": ["a.example.com"]},
        forward={("a.example.com", False): DnsLookupError("SERVFAIL")},
    )
    assert await reverse_name("192.0.2.1", resolver) == ReverseName("a.example.com", False)


async def test_something_that_is_not_an_address_has_no_name() -> None:
    """Nothing is asked about a value that is not an address."""
    resolver = FakeResolver()
    assert await reverse_name("not-an-ip", resolver) is None
    assert resolver.asked == []


# --- DnsResolver, against a stub server ----------------------------------------------------------


class StubDns(asyncio.DatagramProtocol):
    """A tiny authoritative DNS server for tests: answers from a zone, or fails on request."""

    def __init__(self, zone: dict[tuple[str, str], list[str]]) -> None:
        """Answer ``(name, type)`` questions from ``zone``; ``servfail.`` and ``silent.`` names
        fail and go unanswered."""
        self.zone = zone
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Keep the socket to answer on."""
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        """Answer one question."""
        query = dns.message.from_wire(data)
        question = query.question[0]
        name = question.name.to_text()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        if name.endswith("silent."):
            return
        response = dns.message.make_response(query)
        if name.endswith("servfail."):
            response.set_rcode(dns.rcode.SERVFAIL)
        elif (name, rdtype) in self.zone:
            response.answer.append(
                dns.rrset.from_text_list(question.name, 60, "IN", rdtype, self.zone[name, rdtype])
            )
        elif not any(known == name for known, _ in self.zone):
            response.set_rcode(dns.rcode.NXDOMAIN)
        assert self.transport is not None
        self.transport.sendto(response.to_wire(), addr)


@pytest.fixture
async def stub_resolver() -> AsyncIterator[dns.asyncresolver.Resolver]:
    """A dnspython resolver pointed at a :class:`StubDns` on loopback."""
    zone = {
        ("1.2.0.192.in-addr.arpa.", "PTR"): ["mail.example.net."],
        ("mail.example.net.", "A"): ["192.0.2.1"],
        ("mx.example.org.", "AAAA"): ["2001:db8::25"],
    }
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: StubDns(zone), local_addr=("127.0.0.1", 0)
    )
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.port = transport.get_extra_info("sockname")[1]
    try:
        yield resolver
    finally:
        transport.close()


async def test_dns_resolver_answers_ptr_a_and_aaaa(stub_resolver: Any) -> None:
    """Answers come back as names and address strings."""
    resolver = DnsResolver(stub_resolver)
    assert await resolver.ptr("192.0.2.1") == ["mail.example.net."]
    assert await resolver.addresses("mail.example.net", ipv6=False) == ["192.0.2.1"]
    assert await resolver.addresses("mx.example.org", ipv6=True) == ["2001:db8::25"]


async def test_dns_resolver_treats_missing_names_and_records_as_empty(stub_resolver: Any) -> None:
    """NXDOMAIN and an answer without the asked-for type are both empty lists."""
    resolver = DnsResolver(stub_resolver)
    assert await resolver.ptr("192.0.2.2") == []
    assert await resolver.addresses("mail.example.net", ipv6=True) == []


async def test_dns_resolver_raises_for_a_failing_server(stub_resolver: Any) -> None:
    """A server failure is a DnsLookupError, not an empty answer."""
    with pytest.raises(DnsLookupError):
        await DnsResolver(stub_resolver).addresses("host.servfail", ipv6=False)


async def test_dns_resolver_raises_timeout_error_when_unanswered(stub_resolver: Any) -> None:
    """dnspython's timeout becomes the TimeoutError the protocol promises."""
    with pytest.raises(TimeoutError):
        await DnsResolver(stub_resolver, timeout=0.2).addresses("host.silent", ipv6=False)


async def test_dns_resolver_end_to_end_confirms_a_name(stub_resolver: Any) -> None:
    """reverse_name over the real adapter confirms a name the stub zone agrees with."""
    found = await reverse_name("192.0.2.1", DnsResolver(stub_resolver))
    assert found == ReverseName("mail.example.net", True)


def test_dns_resolver_defaults_to_the_system_configuration() -> None:
    """Without a resolver, one is built from the system's settings with the given timeout."""
    resolver = DnsResolver(timeout=1.5)
    assert resolver._resolver.lifetime == 1.5


# --- enrich_ip and enrich_many ------------------------------------------------------------------


async def test_enrich_ip_combines_geo_and_reverse_dns(geo_dir: Path) -> None:
    """Every field is filled from its source."""
    resolver = FakeResolver(
        ptr={"192.0.2.1": ["mail.example.net"]},
        forward={("mail.example.net", False): ["192.0.2.1"]},
    )
    with GeoDatabase(geo_dir) as geo:
        info = await enrich_ip("192.0.2.1", geo, resolver)
    assert info == IpInfo("192.0.2.1", "NL", 64496, "Example Networks", "mail.example.net", True)


async def test_enrich_ip_without_sources_keeps_only_the_address() -> None:
    """With neither geo nor DNS, only the address is known."""
    assert await enrich_ip("192.0.2.1", None, None) == IpInfo("192.0.2.1")


async def test_enrich_ip_without_a_ptr_name(geo_dir: Path) -> None:
    """An address with no PTR record has geo fields but no name."""
    with GeoDatabase(geo_dir) as geo:
        info = await enrich_ip("2001:db8::1", geo, FakeResolver())
    assert info == IpInfo("2001:db8::1", "PT", 64497)


async def test_enrich_ip_of_something_that_is_not_an_address_asks_nothing() -> None:
    """Garbage from a report is returned empty, without a DNS question."""
    resolver = FakeResolver()
    assert await enrich_ip("999.1.1.1", None, resolver) == IpInfo("999.1.1.1")
    assert resolver.asked == []


async def test_enrich_many_looks_each_address_up_once_within_the_limit() -> None:
    """Duplicates are looked up once, and no more than ``concurrency`` lookups run at a time."""
    running = 0
    peak = 0

    class Counting(FakeResolver):
        """Counts PTR questions in flight."""

        async def ptr(self, ip: str) -> list[str]:
            """Count the question while it is in flight."""
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.01)
            running -= 1
            return await super().ptr(ip)

    resolver = Counting()
    ips = [f"192.0.2.{number}" for number in range(1, 9)]
    result = await enrich_many([*ips, ips[0], ips[1]], None, resolver, concurrency=3)
    assert list(result) == ips
    assert result[ips[2]] == IpInfo(ips[2])
    assert peak == 3
    assert len([entry for entry in resolver.asked if entry[0] == "PTR"]) == len(ips)


async def test_enrich_many_reports_each_address_as_it_finishes() -> None:
    """The callback runs once per distinct address, as each one's lookups end, not at the end."""
    finished: list[int] = []

    class Slow(FakeResolver):
        """Answers each PTR question after a delay that grows with the address."""

        async def ptr(self, ip: str) -> list[str]:
            """Wait, then answer."""
            await asyncio.sleep(0.01 * int(ip.rsplit(".", 1)[1]))
            return await super().ptr(ip)

    resolver = Slow()
    ips = [f"192.0.2.{number}" for number in range(1, 5)]
    task = asyncio.create_task(
        enrich_many([*ips, ips[0]], None, resolver, on_done=lambda: finished.append(1))
    )
    await asyncio.sleep(0.025)
    assert 1 <= len(finished) < len(ips)
    await task
    assert len(finished) == len(ips)
