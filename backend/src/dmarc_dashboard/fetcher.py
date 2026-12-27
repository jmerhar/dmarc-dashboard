"""The companion service: fetch report mail, look up new sources, check DNS, raise alerts.

It runs as its own process beside the web application, on the same data directory. Every few
seconds it decides what is due from what the database records (the last fetch run, the last DNS
check, the interface's requests), so a restart skips no work: a request is marked done only once
its work has run, and a round a crash left running is marked failed when the service starts.

The mailbox is read in a worker thread, since :mod:`imaplib` blocks; each message's reports are
stored on the event loop as the thread hands them over, and the folder's position advances with
each message, so a round that fails part way resumes where it stopped. A message that cannot be
read is recorded as failed and passed over rather than read again on every round.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import logging
import re
import signal
import time
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.message import Message
from email.parser import BytesHeaderParser
from email.policy import compat32
from email.policy import default as default_policy
from pathlib import Path
from typing import Any

import dns.asyncresolver
from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.migrations import wait_for_current_schema
from jigkit.models import utcnow
from jigkit.notify import AppriseSender, Sender
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from . import dns_checks, enrich
from .appconfig import after_fetch, imap_settings, load_config, mailbox_configured, read_config
from .config import Settings
from .dnsstate import followed_domains
from .ingest.extract import report_files_in_message
from .ingest.pipeline import Tally, ingest
from .ingest.types import ReportError
from .mail.base import (
    AfterFetch,
    Cursor,
    MailAuthError,
    MailError,
    MailMessage,
    MailSession,
    MailSource,
    MessageKey,
)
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

#: The signals that stop the service between rounds.
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)
#: How often the service looks at what is due, in seconds.
TICK_SECONDS = 5.0
#: How often each domain's DNS records are checked, and the geolocation databases refreshed.
DNS_INTERVAL = timedelta(hours=24)
#: The longest the alerts go without being evaluated, so conditions that depend on time alone,
#: such as reports that stopped arriving, are raised without other work to prompt them.
ALERT_INTERVAL = timedelta(minutes=10)
#: How long after a failed download of the geolocation databases the next is tried.
GEO_RETRY = timedelta(hours=1)
#: How far back the DKIM selectors a DNS check looks for were seen.
SELECTOR_WINDOW = timedelta(days=30)
#: Source addresses looked up per round, so a large import is worked through gradually.
ENRICH_BATCH = 200
#: How long before an address whose lookup found nothing (no country or network while the
#: geolocation databases are installed, no reverse name) is looked up again.
LOOKUP_RETRY = timedelta(days=7)
#: How long before every address is looked up again, since networks and names change hands.
LOOKUP_REFRESH = timedelta(days=90)
#: The file the container's health check reads: touched on every tick, between the steps of
#: long work, and as each source address's lookups finish.
HEARTBEAT = Path("/tmp/dmarc-dashboard-fetcher.heartbeat")
#: How long the database may stay behind the code at startup before the service gives up.
SCHEMA_WAIT_SECONDS = 600.0
#: The error recorded for a round still running when the service started.
INTERRUPTED = "Interrupted: the fetcher stopped before this round finished."
#: The kinds of request the interface makes.
REQUEST_KINDS = ("fetch", "dns")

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
    #: When a download of the geolocation databases last failed; None when none has.
    _geo_failed_at: datetime | None = field(default=None, init=False, repr=False)
    #: When the alerts were last evaluated by this process; None before the first time.
    _alerted_at: datetime | None = field(default=None, init=False, repr=False)

    @property
    def geo_dir(self) -> Path:
        """Where the geolocation databases are kept."""
        return self.settings.data_dir / "geo"

    async def tick(self) -> None:
        """Do whatever is due: a fetch, DNS checks, lookups of new sources, alerts.

        The alerts are evaluated after work that may change them, and at least every
        :data:`ALERT_INTERVAL` otherwise.
        """
        self._beat()
        requests = await self._pending_requests()
        await self._finish_requests(
            [id for kind, ids in requests.items() if kind not in REQUEST_KINDS for id in ids]
        )
        worked = False
        if "fetch" in requests or await self._fetch_due():
            await self.fetch("request" if "fetch" in requests else "schedule")
            await self._finish_requests(requests.get("fetch", []))
            worked = True
        if "dns" in requests or await self._dns_due():
            await self.check_dns()
            await self._finish_requests(requests.get("dns", []))
            worked = True
        if await self.enrich_pending():
            worked = True
        if worked or self._alerts_due():
            await self.evaluate_alerts()

    def _beat(self) -> None:
        """Touch the heartbeat, so the health check sees long work is still moving."""
        self.heartbeat.touch()

    def _alerts_due(self) -> bool:
        """Whether this process has not evaluated the alerts within :data:`ALERT_INTERVAL`."""
        return self._alerted_at is None or self.clock() - self._alerted_at >= ALERT_INTERVAL

    async def evaluate_alerts(self) -> None:
        """Raise and resolve alerts, when there is an alert hook."""
        if self.alerts is None:
            return
        self._beat()
        await self.alerts(self.sessionmaker, self.sender)
        self._alerted_at = self.clock()

    async def _pending_requests(self) -> dict[str, list[int]]:
        """The ids of the interface's requests not done yet, by kind of work."""
        async with session_scope(self.sessionmaker) as db:
            rows = await db.execute(
                select(FetchRequest.kind, FetchRequest.id)
                .where(FetchRequest.done_at.is_(None))
                .order_by(FetchRequest.id)
            )
            pending: dict[str, list[int]] = {}
            for kind, id in rows:
                pending.setdefault(kind, []).append(id)
        return pending

    async def _finish_requests(self, ids: list[int]) -> None:
        """Mark the requests ``ids`` done, once their work has run."""
        if not ids:
            return
        async with session_scope(self.sessionmaker, write=True) as db:
            rows = await db.execute(select(FetchRequest).where(FetchRequest.id.in_(ids)))
            for request in rows.scalars():
                request.done_at = self.clock()

    async def recover_interrupted(self) -> int:
        """Mark the rounds still recorded as running failed, as a crash or kill left them.

        Run once when the service starts, before it fetches; returns how many there were.
        """
        async with session_scope(self.sessionmaker, write=True) as db:
            rows = await db.execute(select(FetchRun).where(FetchRun.status == "running"))
            runs = list(rows.scalars())
            for run in runs:
                run.status = "failed"
                run.error = INTERRUPTED
                run.finished_at = self.clock()
        return len(runs)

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
        """Whether some followed domain has not had its DNS checked within the interval."""
        async with session_scope(self.sessionmaker) as db:
            rows = await db.execute(
                select(Domain.id, func.max(DnsCheck.checked_at))
                .outerjoin(DnsCheck, DnsCheck.domain_id == Domain.id)
                .where(Domain.ignored.is_(False))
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
            # A folder listed twice is read once.
            folders = list(dict.fromkeys(config.imap_folders))
            since = config.fetch_since
            cursors = {
                row.folder: Cursor(row.uidvalidity, row.last_uid)
                for row in (await db.execute(select(MailCursor))).scalars()
            }

        tally = Tally()
        loop = asyncio.get_running_loop()
        #: Why the after-fetch action failed, once it has: it is not tried again this round.
        action_failed: list[str] = []
        #: The messages with reports it was not tried on since, each noted in its record.
        action_skipped: list[MessageKey] = []

        def on_loop[T](work: Coroutine[Any, Any, T]) -> T:
            """Run ``work`` on the event loop from the reading thread, and wait for it."""
            return asyncio.run_coroutine_threadsafe(work, loop).result()

        def act(session: MailSession, message: MailMessage) -> None:
            """Apply the after-fetch action, noting rather than raising its failure."""
            try:
                session.after_fetch(message.key, action, target)
            except MailError as problem:
                action_failed.append(
                    f"The after-fetch action failed, so it was not applied to the rest of the "
                    f"round's messages: {problem}"
                )
                logger.warning("after-fetch action failed: %s", problem)
                on_loop(self._note(message.key, f"after-fetch action failed: {problem}"))

        def skip(message: MailMessage) -> None:
            """Note on a message that the action was not applied, so a person can apply it."""
            action_skipped.append(message.key)
            on_loop(
                self._note(
                    message.key,
                    "after-fetch action skipped: it failed on an earlier message this round",
                )
            )

        def read() -> None:
            """Read every folder in this thread, handing each message to the loop."""
            with self.mailbox(imap).open() as session:
                for folder in folders:
                    for message in session.new_messages(folder, cursors.get(folder), since):
                        if (
                            on_loop(self._take(message, tally, run))
                            and action is not AfterFetch.LEAVE
                        ):
                            if action_failed:
                                skip(message)
                            else:
                                act(session, message)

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
        if action_skipped:
            count = len(action_skipped)
            action_failed.append(
                f"It was skipped for {count} later message{'s' if count != 1 else ''} with "
                "reports, each noted in its record, to be handled by hand."
            )
        if action_failed:
            error = "\n".join(filter(None, [error, *action_failed]))
            status = "failed"
            if mail_status == "ok":
                mail_status = "error"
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

        A message the email package or the parser trips over is recorded as failed, with the
        reason, and passed over like any other, so one malformed message does not stop its
        folder; so is a report whose file the archive refuses for a reason of its own, such as
        a name the file system cannot hold. Failing to store a report in the database, or an
        archive that cannot be written at all (a full or read-only disk), is not the message's
        fault: it raises, ending the round before the cursor passes the message.
        """
        self._beat()
        key = message.key
        headers = _headers(message.raw)
        skipped: list[str] = []
        problems: list[str] = []
        try:
            files = report_files_in_message(
                message.raw, on_error=lambda name, problem: skipped.append(f"{name}: {problem}")
            )
        except Exception as problem:  # malformed content: the message is unreadable, not the round
            logger.warning("message %s is unreadable", key, exc_info=True)
            files = []
            reason = f"{type(problem).__name__}: {problem}"
            tally.fail(f"message {key.uid}", reason)
            problems.append(f"unreadable message: {reason}")
        new = duplicate = 0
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
            row = await _seen_row(db, key)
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

    async def _note(self, key: MessageKey, text: str) -> None:
        """Add a line to the detail recorded for the message ``key``."""
        async with session_scope(self.sessionmaker, write=True) as db:
            row = await _seen_row(db, key)
            row.detail = "\n".join(filter(None, [row.detail, text]))
            db.add(row)

    async def enrich_pending(self) -> int:
        """Look up source addresses that are due; returns how many were.

        Due are addresses never looked up, those whose last lookup found nothing it could have
        found (:data:`LOOKUP_RETRY`), and every address after :data:`LOOKUP_REFRESH`; never-seen
        ones first, at most :data:`ENRICH_BATCH` at a time. A lookup that is turned off keeps
        what an earlier one found.
        """
        async with session_scope(self.sessionmaker) as db:
            config = await read_config(db)
        if not (config.geoip_enabled or config.rdns_enabled):
            return 0
        self._beat()
        geo = self._open_geo() if config.geoip_enabled else None
        now = self.clock()
        due = [IpInfo.ip.is_(None), IpInfo.looked_up_at < now - LOOKUP_REFRESH]
        retry = IpInfo.looked_up_at < now - LOOKUP_RETRY
        if geo is not None and geo.available:
            due.append(retry & (IpInfo.country.is_(None) | IpInfo.asn.is_(None)))
        if config.rdns_enabled:
            due.append(retry & IpInfo.ptr.is_(None))
        async with session_scope(self.sessionmaker) as db:
            rows = await db.execute(
                select(Record.source_ip, IpInfo.looked_up_at)
                .outerjoin(IpInfo, IpInfo.ip == Record.source_ip)
                .where(or_(*due))
                .distinct()
                .order_by(IpInfo.looked_up_at.nulls_first(), Record.source_ip)
                .limit(ENRICH_BATCH)
            )
            ips = [ip for ip, _ in rows]
        if not ips:
            return 0
        resolver = self.ptr_resolver if config.rdns_enabled else None
        # Beaten per address: a batch whose reverse lookups time out takes longer than the
        # health check waits, one address at most a few lookups' timeouts.
        found = await enrich.enrich_many(ips, geo, resolver, on_done=self._beat)
        self._beat()
        async with session_scope(self.sessionmaker, write=True) as db:
            for info in found.values():
                row = await db.get(IpInfo, info.ip) or IpInfo(ip=info.ip)
                if geo is not None:
                    row.country, row.asn, row.as_org = info.country, info.asn, info.as_org
                if resolver is not None:
                    row.ptr, row.ptr_confirmed = info.ptr, info.ptr_confirmed
                row.looked_up_at = self.clock()
                db.add(row)
        return len(found)

    def _open_geo(self) -> enrich.GeoDatabase:
        """The geolocation databases, opened once and reopened after a refresh."""
        if self._geo is None:
            self._geo = enrich.GeoDatabase(self.geo_dir)
        return self._geo

    async def refresh_geo(self) -> None:
        """Download this month's geolocation databases if they are not on disk yet.

        After a failed download nothing is tried for :data:`GEO_RETRY`, so a site that is down
        is not asked again at every DNS check a new domain starts.
        """
        now = self.clock()
        if self._geo_failed_at is not None and now - self._geo_failed_at < GEO_RETRY:
            return
        self.geo_dir.mkdir(parents=True, exist_ok=True)
        results = await enrich.refresh_geo_databases(
            self.geo_dir, http_get=self.http_get, today=now.date()
        )
        failed = any(result.status == "failed" for result in results)
        self._geo_failed_at = now if failed else None
        if any(result.status == "updated" for result in results) and self._geo is not None:
            self._geo.close()
            self._geo = None

    async def refresh_geo_if_enabled(self) -> None:
        """Refresh the geolocation databases when geolocation is on, logging a failure."""
        async with session_scope(self.sessionmaker) as db:
            config = await read_config(db)
        if not config.geoip_enabled:
            return
        self._beat()
        try:
            await self.refresh_geo()
        except Exception:
            logger.exception("refreshing the geolocation databases failed")

    async def check_dns(self) -> list[DnsCheck]:
        """Check each followed domain's records, keeping each result and what changed since.

        Ignored domains are not checked; their earlier checks are kept. A part whose lookups
        failed keeps the records and findings of the last check in which it succeeded
        (:func:`dns_checks.carry_forward`), so an outage neither resolves the alerts they raised
        nor reports them again when it ends.
        """
        async with session_scope(self.sessionmaker) as db:
            domains = await followed_domains(db)
        await self.refresh_geo_if_enabled()
        checks: list[DnsCheck] = []
        for domain in domains:
            self._beat()
            selectors = await self._recent_selectors(domain)
            result = await dns_checks.check_domain(domain.name, selectors, self.dns_resolver)
            async with session_scope(self.sessionmaker, write=True) as db:
                previous = (
                    await db.execute(
                        select(DnsCheck.result, DnsCheck.checked_at)
                        .where(DnsCheck.domain_id == domain.id)
                        .order_by(DnsCheck.checked_at.desc(), DnsCheck.id.desc())
                        .limit(1)
                    )
                ).first()
                if previous is not None:
                    dns_checks.carry_forward(result, previous[0], previous[1].isoformat())
                changes = dns_checks.diff_checks(previous[0] if previous else None, result)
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


async def _seen_row(db: AsyncSession, key: MessageKey) -> MailSeen:
    """The record of the message ``key``, or a new one for it."""
    seen = await db.execute(
        select(MailSeen).where(
            MailSeen.folder == key.folder,
            MailSeen.uidvalidity == key.uidvalidity,
            MailSeen.uid == key.uid,
        )
    )
    return seen.scalar_one_or_none() or MailSeen(
        folder=key.folder, uidvalidity=key.uidvalidity, uid=key.uid
    )


def _headers(raw: bytes) -> Message | None:
    """A message's headers, by the modern policy or else the legacy one; None if neither reads.

    The modern policy parses structured headers as it reads and can raise on a malformed one;
    the legacy policy keeps them as text.
    """
    for policy in (default_policy, compat32):
        try:
            return BytesHeaderParser(policy=policy).parsebytes(raw)
        except Exception:  # the next policy is the fallback
            continue
    return None


def _header(headers, name: str) -> str | None:
    """A header's value, cut to fit its column; None when absent or unreadable."""
    if headers is None:
        return None
    try:
        value = headers.get(name)
        text = str(value) if value else None
    except Exception:  # a malformed header the parser could not decode
        return None
    return text[:500] if text else None


def resolver_for(servers: str | None) -> dns.asyncresolver.Resolver:
    """A resolver asking ``servers`` (comma- or space-separated addresses), or the system's.

    Raises :class:`ValueError` for an entry that is not an IP address.
    """
    names = [name for name in re.split(r"[,\s]+", servers or "") if name]
    if not names:
        return dns.asyncresolver.Resolver()
    for name in names:
        ipaddress.ip_address(name)
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = names
    return resolver


def build_fetcher(settings: Settings, sessionmaker: async_sessionmaker[AsyncSession]) -> Fetcher:
    """The service's fetcher, asking the configured DNS servers and raising alerts."""
    return Fetcher(
        settings,
        sessionmaker,
        dns_resolver=dns_checks.DnsResolver(resolver_for(settings.dns_servers)),
        ptr_resolver=enrich.DnsResolver(resolver_for(settings.dns_servers)),
        alerts=_linking(default_alert_hook(), settings.public_url),
    )


def _linking(hook: AlertHook | None, public_url: str | None) -> AlertHook | None:
    """``hook`` with the dashboard's address, which its notifications link to."""
    return functools.partial(hook, public_url=public_url) if hook is not None else None


def default_alert_hook() -> AlertHook | None:
    """The alert evaluation the service runs after work, and every so often otherwise."""
    from .alerts import evaluate

    return evaluate


async def _with_fetcher(settings: Settings, work: Callable[[Fetcher], Awaitable[int]]) -> int:
    """Run ``work`` with a fetcher on the settings' database, closing everything afterwards."""
    from .cli import require_current_schema

    await require_current_schema(settings)
    engine = create_engine(settings.resolved_database_url)
    fetcher = build_fetcher(settings, create_sessionmaker(engine))
    try:
        return await work(fetcher)
    finally:
        await fetcher.close()
        await engine.dispose()


async def run_once(settings: Settings, trigger: str = "cli") -> int:
    """One fetch round, then lookups and alerts; exits 1 when the round failed."""

    async def work(fetcher: Fetcher) -> int:
        run = await fetcher.fetch(trigger)
        # The databases are downloaded first, so new sources are not looked up without them.
        await fetcher.refresh_geo_if_enabled()
        await fetcher.enrich_pending()
        await fetcher.evaluate_alerts()
        print(
            f"fetch {run.status}: {run.messages} messages, {run.reports_new} new reports, "
            f"{run.reports_duplicate} already kept, {run.failures} not reports"
            + (f"\n  {run.error}" if run.error else "")
        )
        return 0 if run.status in ("ok", "not_configured") else 1

    return await _with_fetcher(settings, work)


async def check_dns_once(settings: Settings) -> int:
    """Check every followed domain's DNS records now and print what was found."""

    async def work(fetcher: Fetcher) -> int:
        for check in await fetcher.check_dns():
            findings = check.result.get("findings", [])
            print(f"{check.result.get('domain')}: {len(findings)} findings")
            for finding in findings:
                print(f"  [{finding['severity']}] {finding['message']}")
        await fetcher.evaluate_alerts()
        return 0

    return await _with_fetcher(settings, work)


async def run_forever(settings: Settings, stop: asyncio.Event | None = None) -> int:
    """The service: wait for the web application's migrations, then tick until stopped.

    SIGTERM and SIGINT set ``stop``: a round in progress finishes, and the service then exits at
    once rather than sleeping out its tick. The service is the container's PID 1, which the
    kernel never stops for a signal it has no handler for, so without one ``docker stop`` would
    wait out its timeout and kill it.
    """
    from .cli import require_migrations

    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in STOP_SIGNALS:
        loop.add_signal_handler(signum, stop.set)
    try:
        require_migrations(settings)
        logger.info("waiting for the database to reach the current schema")
        await wait_for_current_schema(
            settings.resolved_database_url, settings.alembic_dir, timeout=SCHEMA_WAIT_SECONDS
        )
        engine = create_engine(settings.resolved_database_url)
        fetcher = build_fetcher(settings, create_sessionmaker(engine))
        logger.info("fetcher started")
        try:
            if interrupted := await fetcher.recover_interrupted():
                logger.warning("marked %d interrupted fetch rounds failed", interrupted)
            while not stop.is_set():
                started = time.monotonic()
                try:
                    await fetcher.tick()
                except Exception:
                    logger.exception("fetcher tick failed; the next one tries again")
                await _pause(stop, max(0.0, TICK_SECONDS - (time.monotonic() - started)))
        finally:
            await fetcher.close()
            await engine.dispose()
    finally:
        for signum in STOP_SIGNALS:
            loop.remove_signal_handler(signum)
    logger.info("fetcher stopped")
    return 0


async def _pause(stop: asyncio.Event, seconds: float) -> None:
    """Wait ``seconds``, or until ``stop`` is set."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), seconds)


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
