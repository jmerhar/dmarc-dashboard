"""Building reports for the analysis tests, straight into a throwaway database.

The analysis reads only rows, so the tests write rows rather than parsing XML: a
:class:`Builder` makes domains and reports, :func:`record`, :func:`dkim` and :func:`spf` make
what goes in them, and :func:`identify` stands in for the sender identification function.
"""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from jigkit.db import create_engine
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from dmarc_dashboard.models import AuthResult, Base, Domain, IpInfo, Record, Report, SenderLabel
from dmarc_dashboard.senders import SourceIdentity

#: The first day of the reports the tests build.
DAY = datetime(2026, 3, 2, tzinfo=UTC)


@asynccontextmanager
async def open_db(directory: Path) -> AsyncIterator[AsyncSession]:
    """A session on a new database in ``directory``, with the schema created from the models."""
    engine = create_engine(f"sqlite+aiosqlite:///{directory / 'analysis.db'}")
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            yield session
    finally:
        await engine.dispose()


def dkim(domain: str, result: str = "pass", selector: str | None = "s1") -> AuthResult:
    """A DKIM result."""
    return AuthResult(kind="dkim", domain=domain, result=result, selector=selector)


def spf(domain: str, result: str = "pass") -> AuthResult:
    """An SPF result."""
    return AuthResult(kind="spf", domain=domain, result=result, scope="mfrom")


def record(
    ip: str = "192.0.2.1",
    count: int = 1,
    *auth: AuthResult,
    dkim_eval: str | None = "pass",
    spf_eval: str | None = "pass",
    disposition: str = "none",
    header_from: str | None = "example.com",
    envelope_from: str | None = None,
    reasons: tuple[str, ...] = (),
) -> Record:
    """A record of ``count`` messages from ``ip``, aligned unless the verdicts say otherwise."""
    return Record(
        source_ip=ip,
        count=count,
        disposition=disposition,
        dkim=dkim_eval,
        spf=spf_eval,
        header_from=header_from,
        envelope_from=envelope_from,
        reasons=[{"type": reason, "comment": None} for reason in reasons],
        auth_results=list(auth),
    )


def failing(ip: str, count: int, *auth: AuthResult, **kwargs: Any) -> Record:
    """A record that failed DMARC."""
    return record(ip, count, *auth, dkim_eval="fail", spf_eval="fail", **kwargs)


class Builder:
    """Writes domains, reports, address information and labels."""

    def __init__(self, db: AsyncSession) -> None:
        """Write through ``db``."""
        self.db = db
        self._serial = 0

    async def domain(self, name: str) -> Domain:
        """The domain's row, made when it does not exist yet."""
        found = (await self.db.execute(select(Domain).where(Domain.name == name))).scalar()
        if found is None:
            found = Domain(name=name, first_seen=DAY)
            self.db.add(found)
            await self.db.flush()
        return found

    async def report(
        self,
        domain: str = "example.com",
        *records: Record,
        org: str = "google.com",
        begin: datetime = DAY,
        end: datetime | None = None,
        p: str | None = "reject",
        sp: str | None = None,
        np: str | None = None,
        pct: int | None = None,
        adkim: str | None = None,
        aspf: str | None = None,
        report_id: str | None = None,
    ) -> Report:
        """A report on ``domain`` holding ``records``, covering one day from ``begin``."""
        self._serial += 1
        row = Report(
            domain_id=(await self.domain(domain)).id,
            org_name=org,
            report_id=report_id or f"r{self._serial}",
            begin=begin,
            end=end or begin + timedelta(days=1) - timedelta(seconds=1),
            p=p,
            sp=sp,
            np=np,
            pct=pct,
            adkim=adkim,
            aspf=aspf,
            file_path=f"reports/{self._serial}.xml",
            sha256=hashlib.sha256(str(self._serial).encode()).hexdigest(),
            source=f"import:{self._serial}.xml",
            records=list(records),
        )
        self.db.add(row)
        await self.db.flush()
        return row

    async def ip(
        self,
        ip: str,
        country: str | None = None,
        asn: int | None = None,
        as_org: str | None = None,
        ptr: str | None = None,
    ) -> None:
        """What is known about ``ip``."""
        self.db.add(IpInfo(ip=ip, country=country, asn=asn, as_org=as_org, ptr=ptr))
        await self.db.flush()

    async def label(
        self, key: str, name: str | None = None, legitimate: bool | None = None
    ) -> None:
        """A person's label for the sender ``key``."""
        self.db.add(SenderLabel(key=key, name=name, legitimate=legitimate))
        await self.db.flush()


@dataclass(frozen=True)
class Guess:
    """The stand-in's answer."""

    key: str
    name: str
    kind: str
    via: str


def identify(source: SourceIdentity) -> Guess:
    """Name a sender by its reverse name, passing DKIM domain, envelope sender or address.

    A reverse name starting with ``fwd.`` is a forwarder.
    """
    if source.ptr:
        kind = "forwarder" if source.ptr.startswith("fwd.") else "esp"
        return Guess(source.ptr, source.ptr, kind, "ptr")
    if source.dkim_domains:
        return Guess(source.dkim_domains[0], source.dkim_domains[0], "esp", "dkim")
    if source.envelope_from:
        return Guess(source.envelope_from, source.envelope_from, "esp", "envelope")
    return Guess(f"ip:{source.ip}", source.ip, "unknown", "ip")
