"""The companion service: fetch report mail, look up new sources, check DNS, raise alerts.

It runs as its own process beside the web application, on the same data directory. Every few
seconds it decides what is due from what the database records (the last fetch run, the last DNS
check, the interface's requests), so a restart neither repeats nor skips work.

The mailbox is read in a worker thread, since :mod:`imaplib` blocks; each message's reports are
stored on the event loop as the thread hands them over, and the folder's position advances with
each message, so a round that fails part way resumes where it stopped.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.parser import BytesHeaderParser
from email.policy import default as default_policy
from pathlib import Path

from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.migrations import wait_for_current_schema
from jigkit.models import utcnow
from jigkit.notify import AppriseSender, Sender
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from . import dns_checks, enrich
from .appconfig import after_fetch, imap_settings, load_config, mailbox_configured, read_config
from .config import Settings
from .ingest.extract import report_files_in_message
from .ingest.pipeline import Tally, ingest
from .ingest.types import ReportError
from .mail.base import AfterFetch, Cursor, MailAuthError, MailError, MailMessage, MailSource
from .mail.imap import ImapConfig, ImapSource
from .models import (
    AuthResult,
    DnsCheck,
    Domain,
    FetchRequest,
    FetchRun,
    IpInfo,
    MailCursor,
    MailSeen,
    Record,
    Report,
)

logger = logging.getLogger(__name__)

#: How often the service looks at what is due, in seconds.
TICK_SECONDS = 5.0
#: How often each domain's DNS records are checked, and the geolocation databases refreshed.
DNS_INTERVAL = timedelta(hours=24)
#: How far back the DKIM selectors a DNS check looks for were seen.
SELECTOR_WINDOW = timedelta(days=30)
#: Source addresses looked up per round, so a large import is worked through gradually.
ENRICH_BATCH = 200
#: The file the container's health check reads: touched on every tick.
HEARTBEAT = Path("/tmp/dmarc-dashboard-fetcher.heartbeat")
#: How long the database may stay behind the code at startup before the service gives up.
SCHEMA_WAIT_SECONDS = 600.0

#: Raises alerts after a round; :mod:`dmarc_dashboard.alerts` supplies the real one.
type AlertHook = Callable[[async_sessionmaker[AsyncSession], Sender], Awaitable[None]]


@dataclass
class Fetcher:
    """The service's work, each piece callable on its own so tests and commands can drive it."""

    settings: Settings
    sessionmaker: async_sessionmaker[AsyncSession]
    #: Opens the configured mailbox; tests pass one that answers without a server.
    mailbox: Callable[[ImapConfig], MailSource] = ImapSource
    dns_resolver: dns_checks.Resolver = field(default_factory=dns_checks.DnsResolver)
    ptr_resolver: enrich.Resolver = field(default_factory=enrich.DnsResolver)
    sender: Sender = field(default_factory=AppriseSender)
    alerts: AlertHook | None = None
    #: Downloads the geolocation databases; None uses the real downloader.
    http_get: enrich.HttpGet | None = None
    clock: Callable[[], datetime] = utcnow
    #: Touched on every tick, for the container's health check.
    heartbeat: Path = HEARTBEAT
    _geo: enrich.GeoDatabase | None = field(default=None, init=False, repr=False)

    @property
    def geo_dir(self) -> Path:
        """Where the geolocation databases are kept."""
        return self.settings.data_dir / "geo"

    async def tick(self) -> None:
        """Do whatever is due: a fetch, DNS checks, lookups of new sources, alerts."""
        self.heartbeat.touch()
        requested = await self._take_requests()
        worked = False
        if "fetch" in requested or await self._fetch_due():
            await self.fetch("request" if "fetch" in requested else "schedule")
            worked = True
        if "dns" in requested or await self._dns_due():
            await self.check_dns()
            worked = True
        if await self.enrich_pending():
            worked = True
        if worked and self.alerts is not None:
            await self.alerts(self.sessionmaker, self.sender)

    async def _take_requests(self) -> set[str]:
        """The kinds of work the interface asked for, marked done as they are taken."""
        async with session_scope(self.sessionmaker, write=True) as db:
            rows = await db.execute(select(FetchRequest).where(FetchRequest.done_at.is_(None)))
            requests = list(rows.scalars())
            for request in requests:
                request.done_at = self.clock()
        return {request.kind for request in requests}

    async def _fetch_due(self) -> bool:
        """Whether the fetch interval has passed since the last round started."""
        async with session_scope(self.sessionmaker) as db:
            config = await read_config(db)
            if not mailbox_configured(config):
                return False
            last = (await db.execute(select(func.max(FetchRun.started_at)))).scalar_one()
        interval = timedelta(minutes=config.fetch_interval_minutes)
        return last is None or self.clock() - last >= interval

    async def _dns_due(self) -> bool:
        """Whether some domain has not had its DNS checked within the interval."""
        async with session_scope(self.sessionmaker) as db:
            rows = await db.execute(
                select(Domain.id, func.max(DnsCheck.checked_at))
                .outerjoin(DnsCheck, DnsCheck.domain_id == Domain.id)
                .group_by(Domain.id)
            )
            latest = [checked for _, checked in rows]
        if not latest:
            return False
        if any(checked is None for checked in latest):
            return True
        return self.clock() - min(latest) >= DNS_INTERVAL

    async def fetch(self, trigger: str) -> FetchRun:
        """One round of fetching: every configured folder, past its cursor."""
        async with session_scope(self.sessionmaker, write=True) as db:
            config = await load_config(db)
            run = FetchRun(trigger=trigger, started_at=self.clock())
            if not mailbox_configured(config):
                run.status = "not_configured"
                run.finished_at = self.clock()
                db.add(run)
                return run
            db.add(run)
            await db.flush()
            try:
                imap = imap_settings(config)
                action, target = after_fetch(config)
            except ValueError as problem:
                # Only a database edited by hand gets here: the settings API validates first.
                run.status = "failed"
                run.error = f"The saved mailbox settings are invalid: {problem}"
                run.finished_at = self.clock()
                config.mail_status = "error"
                config.mail_error = run.error
                config.mail_checked_at = self.clock()
                return run
            folders = list(config.imap_folders)
            since = config.fetch_since
            cursors = {
                row.folder: Cursor(row.uidvalidity, row.last_uid)
                for row in (await db.execute(select(MailCursor))).scalars()
            }

        tally = Tally()
        loop = asyncio.get_running_loop()

        def take(message: MailMessage) -> bool:
            """Store one message's reports from the reading thread; whether to act on it."""
            return asyncio.run_coroutine_threadsafe(self._take(message, tally, run), loop).result()

        def read() -> None:
            """Read every folder in this thread, handing each message to the loop."""
            with self.mailbox(imap).open() as session:
                for folder in folders:
                    for message in session.new_messages(folder, cursors.get(folder), since):
                        if take(message) and action is not AfterFetch.LEAVE:
                            session.after_fetch(message.key, action, target)

        status, error, mail_status = "ok", None, "ok"
        try:
            await asyncio.to_thread(read)
        except MailAuthError as problem:
            status, error, mail_status = "failed", str(problem), "auth_failed"
        except MailError as problem:
            status, error, mail_status = "failed", str(problem), "error"
        except Exception as problem:
            logger.exception("fetch failed")
            status, error, mail_status = "failed", f"{type(problem).__name__}: {problem}", "error"
        if error:
            logger.warning("fetch failed: %s", error)

        async with session_scope(self.sessionmaker, write=True) as db:
            stored = await db.get(FetchRun, run.id)
            assert stored is not None
            stored.status = status
            stored.error = error
            stored.finished_at = self.clock()
            stored.reports_new = tally.new
            stored.reports_duplicate = tally.duplicate
            stored.failures = len(tally.failed)
            stored.messages = run.messages
            config = await load_config(db)
            config.mail_status = mail_status
            config.mail_error = error
            config.mail_checked_at = self.clock()
        logger.info(
            "fetch %s: %d messages, %d new reports, %d duplicates, %d not reports",
            status,
            run.messages,
            tally.new,
            tally.duplicate,
            len(tally.failed),
        )
        return stored

    async def _take(self, message: MailMessage, tally: Tally, run: FetchRun) -> bool:
        """Store a message's reports and record it, advancing its folder's cursor.

        Returns whether the after-fetch action applies: only to messages that carried reports,
        so other mail in a shared folder is never marked or moved, and not to one whose reports
        could not be read, which stays where a person can look at it.
        """
        self.heartbeat.touch()
        key = message.key
        headers = BytesHeaderParser(policy=default_policy).parsebytes(message.raw)
        skipped: list[str] = []
        files = report_files_in_message(
            message.raw, on_error=lambda name, problem: skipped.append(f"{name}: {problem}")
        )
        new = duplicate = 0
        problems: list[str] = []
        source = f"imap:{key.folder}:{key.uidvalidity}:{key.uid}"
        for file in files:
            try:
                stored = await ingest(self.sessionmaker, self.settings.data_dir, file, source)
            except ReportError as problem:
                tally.fail(file.filename, str(problem))
                problems.append(f"{file.filename}: {problem}")
                continue
            tally.add(stored)
            if stored.status == "new":
                new += 1
            else:
                duplicate += 1
        if problems:
            outcome = "failed"
        elif new:
            outcome = "imported"
        elif duplicate:
            outcome = "duplicate"
        else:
            outcome = "no_reports"
        run.messages += 1
        async with session_scope(self.sessionmaker, write=True) as db:
            seen = await db.execute(
                select(MailSeen).where(
                    MailSeen.folder == key.folder,
                    MailSeen.uidvalidity == key.uidvalidity,
                    MailSeen.uid == key.uid,
                )
            )
            row = seen.scalar_one_or_none() or MailSeen(
                folder=key.folder, uidvalidity=key.uidvalidity, uid=key.uid
            )
            row.message_id = _header(headers, "Message-ID")
            row.subject = _header(headers, "Subject")
            row.outcome = outcome
            row.reports = new + duplicate
            row.detail = "\n".join(problems + [f"skipped {item}" for item in skipped]) or None
            row.seen_at = self.clock()
            db.add(row)
            cursor = await db.get(MailCursor, key.folder)
            if cursor is None or cursor.uidvalidity != key.uidvalidity:
                if cursor is not None:
                    await db.delete(cursor)
                    await db.flush()
                db.add(MailCursor(folder=key.folder, uidvalidity=key.uidvalidity, last_uid=key.uid))
            elif key.uid > cursor.last_uid:
                cursor.last_uid = key.uid
        return outcome in ("imported", "duplicate")

    async def enrich_pending(self) -> int:
        """Look up source addresses not looked up yet; returns how many were."""
        async with session_scope(self.sessionmaker) as db:
            config = await read_config(db)
            if not (config.geoip_enabled or config.rdns_enabled):
                return 0
            rows = await db.execute(
                select(Record.source_ip)
                .outerjoin(IpInfo, IpInfo.ip == Record.source_ip)
                .where(IpInfo.ip.is_(None))
                .distinct()
                .limit(ENRICH_BATCH)
            )
            ips = list(rows.scalars())
        if not ips:
            return 0
        geo = self._open_geo() if config.geoip_enabled else None
        resolver = self.ptr_resolver if config.rdns_enabled else None
        found = await enrich.enrich_many(ips, geo, resolver)
        async with session_scope(self.sessionmaker, write=True) as db:
            for info in found.values():
                await db.merge(
                    IpInfo(
                        ip=info.ip,
                        ptr=info.ptr,
                        ptr_confirmed=info.ptr_confirmed,
                        asn=info.asn,
                        as_org=info.as_org,
                        country=info.country,
                        looked_up_at=self.clock(),
                    )
                )
        return len(found)

    def _open_geo(self) -> enrich.GeoDatabase:
        """The geolocation databases, opened once and reopened after a refresh."""
        if self._geo is None:
            self._geo = enrich.GeoDatabase(self.geo_dir)
        return self._geo

    async def refresh_geo(self) -> None:
        """Download this month's geolocation databases if they are not on disk yet."""
        self.geo_dir.mkdir(parents=True, exist_ok=True)
        results = await enrich.refresh_geo_databases(
            self.geo_dir, http_get=self.http_get, today=self.clock().date()
        )
        if any(result.status == "updated" for result in results) and self._geo is not None:
            self._geo.close()
            self._geo = None

    async def check_dns(self) -> list[DnsCheck]:
        """Check every domain's records, keeping each result and what changed since the last."""
        async with session_scope(self.sessionmaker) as db:
            config = await read_config(db)
            domains = list((await db.execute(select(Domain).order_by(Domain.name))).scalars())
        if config.geoip_enabled:
            try:
                await self.refresh_geo()
            except Exception:
                logger.exception("refreshing the geolocation databases failed")
        checks: list[DnsCheck] = []
        for domain in domains:
            selectors = await self._recent_selectors(domain)
            result = await dns_checks.check_domain(domain.name, selectors, self.dns_resolver)
            async with session_scope(self.sessionmaker, write=True) as db:
                previous = (
                    await db.execute(
                        select(DnsCheck.result)
                        .where(DnsCheck.domain_id == domain.id)
                        .order_by(DnsCheck.checked_at.desc(), DnsCheck.id.desc())
                        .limit(1)
                    )
                ).scalar_one_or_none()
                changes = dns_checks.diff_checks(previous, result)
                check = DnsCheck(
                    domain_id=domain.id,
                    checked_at=self.clock(),
                    result=result.to_dict(),
                    changes=[change.to_dict() for change in changes],
                )
                db.add(check)
            checks.append(check)
        return checks

    async def _recent_selectors(self, domain: Domain) -> list[str]:
        """The DKIM selectors that signed for ``domain`` in reports of the last month."""
        async with session_scope(self.sessionmaker) as db:
            rows = await db.execute(
                select(AuthResult.selector)
                .join(Record, Record.id == AuthResult.record_id)
                .join(Report, Report.id == Record.report_id)
                .where(
                    AuthResult.kind == "dkim",
                    AuthResult.domain == domain.name,
                    AuthResult.selector.is_not(None),
                    Report.begin >= self.clock() - SELECTOR_WINDOW,
                )
                .distinct()
                .order_by(AuthResult.selector)
            )
            return [selector for selector in rows.scalars() if selector]

    async def request(self, kind: str) -> None:
        """Ask for work at the next tick, as the interface does."""
        async with session_scope(self.sessionmaker, write=True) as db:
            db.add(FetchRequest(kind=kind, requested_at=self.clock()))

    async def close(self) -> None:
        """Release the geolocation databases."""
        if self._geo is not None:
            self._geo.close()
            self._geo = None


def _header(headers, name: str) -> str | None:
    """A header's value, cut to fit its column; None when absent or unreadable."""
    try:
        value = headers.get(name)
    except Exception:  # a malformed header the parser could not decode
        return None
    return str(value)[:500] if value else None


def default_alert_hook() -> AlertHook | None:
    """The alert evaluation the service runs after a round that did something."""
    from .alerts import evaluate

    return evaluate


async def _with_fetcher(settings: Settings, work: Callable[[Fetcher], Awaitable[int]]) -> int:
    """Run ``work`` with a fetcher on the settings' database, closing everything afterwards."""
    from .cli import require_current_schema

    await require_current_schema(settings)
    engine = create_engine(settings.resolved_database_url)
    fetcher = Fetcher(settings, create_sessionmaker(engine), alerts=default_alert_hook())
    try:
        return await work(fetcher)
    finally:
        await fetcher.close()
        await engine.dispose()


async def run_once(settings: Settings, trigger: str = "cli") -> int:
    """One fetch round, then lookups and alerts; exits 1 when the round failed."""

    async def work(fetcher: Fetcher) -> int:
        run = await fetcher.fetch(trigger)
        await fetcher.enrich_pending()
        if fetcher.alerts is not None:
            await fetcher.alerts(fetcher.sessionmaker, fetcher.sender)
        print(
            f"fetch {run.status}: {run.messages} messages, {run.reports_new} new reports, "
            f"{run.reports_duplicate} already kept, {run.failures} not reports"
            + (f"\n  {run.error}" if run.error else "")
        )
        return 0 if run.status in ("ok", "not_configured") else 1

    return await _with_fetcher(settings, work)


async def check_dns_once(settings: Settings) -> int:
    """Check every domain's DNS records now and print what was found."""

    async def work(fetcher: Fetcher) -> int:
        for check in await fetcher.check_dns():
            findings = check.result.get("findings", [])
            print(f"{check.result.get('domain')}: {len(findings)} findings")
            for finding in findings:
                print(f"  [{finding['severity']}] {finding['message']}")
        if fetcher.alerts is not None:
            await fetcher.alerts(fetcher.sessionmaker, fetcher.sender)
        return 0

    return await _with_fetcher(settings, work)


async def run_forever(settings: Settings) -> int:
    """The service: wait for the web application's migrations, then tick until stopped."""
    logger.info("waiting for the database to reach the current schema")
    await wait_for_current_schema(
        settings.resolved_database_url, settings.alembic_dir, timeout=SCHEMA_WAIT_SECONDS
    )
    engine = create_engine(settings.resolved_database_url)
    fetcher = Fetcher(settings, create_sessionmaker(engine), alerts=default_alert_hook())
    logger.info("fetcher started")
    try:
        while True:
            started = time.monotonic()
            try:
                await fetcher.tick()
            except Exception:
                logger.exception("fetcher tick failed; the next one tries again")
            await asyncio.sleep(max(0.0, TICK_SECONDS - (time.monotonic() - started)))
    finally:
        await fetcher.close()
        await engine.dispose()


def heartbeat_is_fresh(max_age_seconds: float = 120.0, path: Path = HEARTBEAT) -> bool:
    """Whether the service ticked recently, for the container's health check."""
    try:
        return time.time() - path.stat().st_mtime <= max_age_seconds
    except FileNotFoundError:
        return False


__all__ = [
    "Fetcher",
    "check_dns_once",
    "heartbeat_is_fresh",
    "run_forever",
    "run_once",
]
