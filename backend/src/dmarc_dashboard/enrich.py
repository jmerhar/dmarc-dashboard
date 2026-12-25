"""What is known about a report's source addresses: country, network and host name.

Country and autonomous system come from DB-IP's free "Lite" databases, read offline from MMDB
files that :func:`refresh_geo_databases` downloads once a month. Host names come from reverse DNS,
forward-confirmed so that a name an address's owner merely claims is told apart from one the
name's owner agrees with. Both are optional: without the files or without DNS, the fields are
None and the rest of the application works without them.

Nothing here touches the database; callers cache what it returns.
"""

from __future__ import annotations

import asyncio
import gzip
import io
import ipaddress
import logging
import os
import re
import tempfile
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import IO, Any, Literal, Protocol, Self

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
import maxminddb

logger = logging.getLogger(__name__)

#: The credit DB-IP's licence (CC BY 4.0) asks for wherever its data is shown.
GEO_ATTRIBUTION = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"

#: The file names the databases are kept under, the same every month.
COUNTRY_FILE = "dbip-country-lite.mmdb"
ASN_FILE = "dbip-asn-lite.mmdb"
#: Where each month's release is published; ``kind`` is ``country`` or ``asn``, ``month`` is
#: ``YYYY-MM``.
DOWNLOAD_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
#: The largest compressed download accepted. A release is around 8 MB.
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
#: The largest database accepted once decompressed.
MAX_DATABASE_BYTES = 256 * 1024 * 1024
#: How long a download may take, in seconds.
DOWNLOAD_TIMEOUT = 120.0

#: How long one DNS question may take, in seconds.
DNS_TIMEOUT = 3.0
#: How many of an address's PTR names are forward-checked. Almost every address has one.
MAX_PTR_NAMES = 3
#: How many addresses :func:`enrich_many` looks up at once.
ENRICH_CONCURRENCY = 16

_MONTH = re.compile(r"\d{4}-\d{2}")
_CHUNK = 1024 * 1024

#: Fetches a URL's body; None when the server says it does not exist (404).
HttpGet = Callable[[str], Awaitable[bytes | None]]


@dataclass(frozen=True)
class IpGeo:
    """What the offline databases say about an address; None where they say nothing."""

    #: ISO 3166-1 alpha-2, upper case.
    country: str | None = None
    asn: int | None = None
    #: The autonomous system's organisation as registered, e.g. ``GOOGLE``.
    as_org: str | None = None


@dataclass(frozen=True)
class ReverseName:
    """An address's PTR name, and whether that name resolves back to the address."""

    #: Lower case, without the trailing dot.
    name: str
    confirmed: bool


@dataclass(frozen=True)
class IpInfo:
    """Everything known about one source address."""

    ip: str
    country: str | None = None
    asn: int | None = None
    as_org: str | None = None
    ptr: str | None = None
    #: Whether ``ptr`` is forward-confirmed. A name that is not can be set by whoever controls
    #: the address's reverse zone, so it says nothing reliable about who the sender is.
    ptr_confirmed: bool = False


@dataclass(frozen=True)
class GeoRefresh:
    """What :func:`refresh_geo_databases` did with one database."""

    #: ``country`` or ``asn``.
    kind: str
    #: The release now on disk, ``YYYY-MM``; None when there is none.
    month: str | None
    #: ``current``: already the newest release; ``updated``: a newer one was installed;
    #: ``unavailable``: neither this month's nor last month's is published; ``failed``: the
    #: download or the file was bad, and whatever was on disk is kept.
    status: Literal["current", "updated", "unavailable", "failed"]


def _open_reader(path: Path) -> Any:
    """Open one MMDB file; None when it is missing or unreadable."""
    if not path.exists():
        return None
    try:
        return maxminddb.open_database(str(path))
    except (OSError, ValueError, maxminddb.InvalidDatabaseError) as error:
        logger.warning("Ignoring unreadable geo database %s: %s", path, error)
        return None


def _get(reader: Any, ip: str) -> dict[str, Any]:
    """One address's record from ``reader``; empty when there is no reader, record or answer."""
    if reader is None:
        return {}
    try:
        record = reader.get(ip)
    except ValueError:
        # Not an address, or an IPv6 address asked of an IPv4-only database.
        return {}
    except maxminddb.InvalidDatabaseError as error:
        logger.warning("Geo database lookup of %s failed: %s", ip, error)
        return {}
    return record if isinstance(record, dict) else {}


class GeoDatabase:
    """The two DB-IP databases in a directory, open for lookups.

    Either file may be missing or unreadable, and lookups then leave its fields None. The files
    are opened once; after :func:`refresh_geo_databases` installs new ones, open a new instance
    to read them.
    """

    def __init__(self, directory: Path) -> None:
        """Open the databases in ``directory``."""
        self._country = _open_reader(directory / COUNTRY_FILE)
        self._asn = _open_reader(directory / ASN_FILE)

    @property
    def available(self) -> bool:
        """Whether at least one of the databases could be opened."""
        return self._country is not None or self._asn is not None

    def lookup(self, ip: str) -> IpGeo:
        """What the databases know about ``ip``."""
        country = _get(self._country, ip).get("country")
        iso_code = country.get("iso_code") if isinstance(country, dict) else None
        asn_record = _get(self._asn, ip)
        asn = asn_record.get("autonomous_system_number")
        as_org = asn_record.get("autonomous_system_organization")
        return IpGeo(
            country=iso_code.upper() if isinstance(iso_code, str) else None,
            asn=asn if isinstance(asn, int) else None,
            as_org=as_org if isinstance(as_org, str) and as_org else None,
        )

    def close(self) -> None:
        """Release the files."""
        for reader in (self._country, self._asn):
            if reader is not None:
                reader.close()
        self._country = self._asn = None

    def __enter__(self) -> Self:
        """Use as a context manager that closes the files on exit."""
        return self

    def __exit__(self, *_exc: object) -> None:
        """Close the files."""
        self.close()


class HttpxGet:
    """The production :data:`HttpGet`: one GET with a timeout and a cap on the body's size."""

    def __init__(
        self,
        *,
        timeout: float = DOWNLOAD_TIMEOUT,
        max_bytes: int = MAX_DOWNLOAD_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Configure the client; ``transport`` replaces the network, for tests."""
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._transport = transport

    async def __call__(self, url: str) -> bytes | None:
        """Fetch ``url``; None on 404, an exception on any other failure or an oversized body.

        The body is read raw: the files are gzip archives, and a server that labels one with a
        gzip ``Content-Encoding`` must not have it unpacked here.
        """
        async with (
            httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=True,
                headers={"Accept-Encoding": "identity", "User-Agent": "dmarc-dashboard"},
            ) as client,
            client.stream("GET", url) as response,
        ):
            if response.status_code == 404:
                return None
            response.raise_for_status()
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_raw():
                size += len(chunk)
                if size > self._max_bytes:
                    raise ValueError(f"{url} is larger than {self._max_bytes} bytes")
                chunks.append(chunk)
            return b"".join(chunks)


def _months(today: date) -> tuple[str, str]:
    """This month and the previous one, as ``YYYY-MM``."""
    previous = today.replace(day=1) - timedelta(days=1)
    return today.strftime("%Y-%m"), previous.strftime("%Y-%m")


def _month_file(path: Path) -> Path:
    """The sidecar that records which month's release ``path`` holds."""
    return path.with_name(path.name + ".month")


def _installed_month(path: Path) -> str | None:
    """The release ``path`` holds, or None when there is no file or no readable record of it."""
    sidecar = _month_file(path)
    if not path.exists() or not sidecar.exists():
        return None
    month = sidecar.read_text(encoding="utf-8").strip()
    return month if _MONTH.fullmatch(month) else None


def _gunzip(body: bytes, out: IO[bytes], max_bytes: int) -> None:
    """Decompress ``body`` into ``out``, refusing more than ``max_bytes``."""
    size = 0
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as archive:
        while chunk := archive.read(_CHUNK):
            size += len(chunk)
            if size > max_bytes:
                raise ValueError(f"database is larger than {max_bytes} bytes")
            out.write(chunk)


def _install(path: Path, body: bytes, month: str, max_bytes: int) -> None:
    """Unpack ``body`` beside ``path``, check it is a database, and move it into place.

    The temporary file is in the same directory so that the final rename is atomic: a reader
    sees the old file or the new one, never half of one.
    """
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as out:
            _gunzip(body, out, max_bytes)
        maxminddb.open_database(temporary).close()
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    _month_file(path).write_text(month + "\n", encoding="utf-8")


async def _refresh_one(
    directory: Path, kind: str, filename: str, http_get: HttpGet, today: date, max_bytes: int
) -> GeoRefresh:
    """Bring one database up to date; see :func:`refresh_geo_databases`."""
    path = directory / filename
    installed = _installed_month(path)
    for month in _months(today):
        if installed is not None and installed >= month:
            return GeoRefresh(kind, installed, "current")
        url = DOWNLOAD_URL.format(kind=kind, month=month)
        try:
            body = await http_get(url)
            if body is None:
                continue
            await asyncio.to_thread(_install, path, body, month, max_bytes)
        except Exception as error:  # any failure keeps the installed file
            logger.warning("Could not update the %s database from %s: %s", kind, url, error)
            return GeoRefresh(kind, installed, "failed")
        logger.info("Installed the %s database for %s", kind, month)
        return GeoRefresh(kind, month, "updated")
    return GeoRefresh(kind, installed, "unavailable")


async def refresh_geo_databases(
    directory: Path,
    *,
    http_get: HttpGet | None = None,
    today: date | None = None,
    max_bytes: int = MAX_DATABASE_BYTES,
) -> list[GeoRefresh]:
    """Download this month's DB-IP releases into ``directory`` unless they are already there.

    DB-IP publishes early in each month; until this month's file exists, last month's is the
    newest and is fetched instead. Each file is unpacked, opened to check it is a database, and
    renamed over the old one; any failure leaves the old one in place. A file already holding
    this month's release (recorded in a ``.month`` file beside it) is not downloaded again.

    ``http_get`` defaults to :class:`HttpxGet` and ``today`` to the current date.
    """
    directory.mkdir(parents=True, exist_ok=True)
    fetch = http_get if http_get is not None else HttpxGet()
    day = today if today is not None else date.today()
    return [
        await _refresh_one(directory, kind, filename, fetch, day, max_bytes)
        for kind, filename in (("country", COUNTRY_FILE), ("asn", ASN_FILE))
    ]


class DnsLookupError(Exception):
    """A DNS question that failed for a reason other than the name or record not existing."""


class Resolver(Protocol):
    """The DNS questions reverse lookups ask.

    Both return an empty list when the name or record does not exist, and raise
    :class:`DnsLookupError` or :class:`TimeoutError` when the question could not be answered.
    """

    async def ptr(self, ip: str) -> list[str]:
        """The PTR names of ``ip``."""
        ...

    async def addresses(self, name: str, *, ipv6: bool) -> list[str]:
        """The AAAA (``ipv6``) or A addresses of ``name``."""
        ...


class DnsResolver:
    """:class:`Resolver` on dnspython's asynchronous resolver."""

    def __init__(
        self, resolver: dns.asyncresolver.Resolver | None = None, *, timeout: float = DNS_TIMEOUT
    ) -> None:
        """Wrap ``resolver``, by default one configured from the system's settings."""
        self._resolver = resolver if resolver is not None else dns.asyncresolver.Resolver()
        self._resolver.lifetime = timeout

    async def _ask(self, question: Awaitable[dns.resolver.Answer]) -> dns.resolver.Answer | None:
        """Await one question; None when the name or record does not exist."""
        try:
            return await question
        except dns.resolver.NXDOMAIN, dns.resolver.NoAnswer:
            return None
        except dns.exception.Timeout as error:
            raise TimeoutError(str(error)) from error
        except dns.exception.DNSException as error:
            raise DnsLookupError(str(error)) from error

    async def ptr(self, ip: str) -> list[str]:
        """The PTR names of ``ip``."""
        answer = await self._ask(self._resolver.resolve_address(ip))
        return [] if answer is None else [record.target.to_text() for record in answer]

    async def addresses(self, name: str, *, ipv6: bool) -> list[str]:
        """The AAAA (``ipv6``) or A addresses of ``name``."""
        answer = await self._ask(self._resolver.resolve(name, "AAAA" if ipv6 else "A"))
        return [] if answer is None else [record.address for record in answer]


def _host_name(name: str) -> str:
    """A DNS name in the form names are compared and stored in: lower case, no trailing dot."""
    return name.strip().rstrip(".").lower()


def _matches(address: ipaddress.IPv4Address | ipaddress.IPv6Address, found: list[str]) -> bool:
    """Whether ``address`` is among the ``found`` addresses, however they are written."""
    for candidate in found:
        try:
            if ipaddress.ip_address(candidate) == address:
                return True
        except ValueError:
            continue
    return False


async def reverse_name(
    ip: str, resolver: Resolver, *, timeout: float = DNS_TIMEOUT
) -> ReverseName | None:
    """The PTR name of ``ip``, forward-confirmed where possible (FCrDNS).

    A name is confirmed when it resolves back to ``ip``. When there are several, the first that
    is confirmed is returned, or else the first. None when ``ip`` is not an address, has no PTR
    record, or the PTR question fails or times out; a forward question that fails or times out
    leaves the name unconfirmed.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    try:
        async with asyncio.timeout(timeout):
            raw_names = await resolver.ptr(str(address))
    except (TimeoutError, DnsLookupError) as error:
        logger.debug("PTR lookup of %s failed: %s", ip, error)
        return None
    names = list(dict.fromkeys(name for name in map(_host_name, raw_names) if name))
    if not names:
        return None
    for name in names[:MAX_PTR_NAMES]:
        try:
            async with asyncio.timeout(timeout):
                found = await resolver.addresses(name, ipv6=address.version == 6)
        except (TimeoutError, DnsLookupError) as error:
            logger.debug("Forward lookup of %s failed: %s", name, error)
            continue
        if _matches(address, found):
            return ReverseName(name, confirmed=True)
    return ReverseName(names[0], confirmed=False)


async def enrich_ip(ip: str, geo: GeoDatabase | None, resolver: Resolver | None) -> IpInfo:
    """Everything known about ``ip``: ``geo`` and ``resolver`` may each be None to skip them.

    A value that is not an address gets an empty result rather than an error, since report
    contents come from strangers.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return IpInfo(ip=ip)
    found = geo.lookup(ip) if geo is not None else IpGeo()
    reverse = await reverse_name(ip, resolver) if resolver is not None else None
    return IpInfo(
        ip=ip,
        country=found.country,
        asn=found.asn,
        as_org=found.as_org,
        ptr=reverse.name if reverse else None,
        ptr_confirmed=reverse.confirmed if reverse else False,
    )


async def enrich_many(
    ips: Iterable[str],
    geo: GeoDatabase | None,
    resolver: Resolver | None,
    *,
    concurrency: int = ENRICH_CONCURRENCY,
    on_done: Callable[[], None] | None = None,
) -> dict[str, IpInfo]:
    """:func:`enrich_ip` for each distinct address, at most ``concurrency`` at a time.

    :param on_done: called as each address's lookups finish, so a caller can show it is still
        moving: a batch can take minutes when the reverse lookups time out, while one address
        takes at most a PTR question and :data:`MAX_PTR_NAMES` forward ones.
    """
    limit = asyncio.Semaphore(concurrency)

    async def one(ip: str) -> IpInfo:
        """Enrich one address once a slot is free."""
        async with limit:
            found = await enrich_ip(ip, geo, resolver)
        if on_done is not None:
            on_done()
        return found

    async with asyncio.TaskGroup() as group:
        tasks = {ip: group.create_task(one(ip)) for ip in dict.fromkeys(ips)}
    return {ip: task.result() for ip, task in tasks.items()}
