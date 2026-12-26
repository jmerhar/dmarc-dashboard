#!/usr/bin/env python3
"""Render the README's screenshot from synthetic reports.

Everything happens in a throwaway directory that is removed afterwards:

1. the interface is built into it (``npm run build``), unless ``--static`` names a build;
2. the database is migrated, and DMARC aggregate reports for three fictional domains
   (``example.com``, ``example.org``, ``example.net``) are written as gzipped XML and imported
   with the application's own ``import`` command. They cover ``--days`` days up to ``--end``,
   from several reporters, with senders on documentation addresses (RFC 5737 and RFC 3849):
   Google Workspace, Microsoft 365, Amazon SES, a newsletter service whose DKIM is fixed part
   way through, a forwarder, a helpdesk that never aligns, and spoofing sources with one
   campaign that makes a spike of failing mail. ``example.com`` moves from ``p=none`` to
   ``p=quarantine`` during the period;
3. the sources' lookups (PTR names, networks, countries) are written as the fetcher would have
   found them, so no address is looked up; a mailbox is entered and senders are labelled; the
   DNS checks run against an in-memory resolver and the alerts are evaluated, both through the
   fetcher's own code;
4. the web application starts on a free local port, the first account is made through the API,
   and headless Chrome, driven over the DevTools protocol with that account's session cookie,
   captures the overview in the light theme;
5. Chrome and the server are stopped and the directory is removed.

The reports are the same on every run for the same ``--end``. It defaults to yesterday (UTC), the
last whole day receivers report on, so that the alerts that depend on the time, such as reports
that stop arriving, see current data.

Usage, from the repository root, with the backend's virtualenv (``make screenshot`` runs it)::

    backend/.venv/bin/python bin/demo.py [--out docs/screenshot.png] [--dom page.html]
        [--end YYYY-MM-DD] [--days 45] [--static frontend/dist] [--width 1280] [--height 860]

Environment: ``CHROME``, the Chrome or Chromium binary (default: Google Chrome's usual place on
macOS, else ``google-chrome``, ``chromium`` or ``chromium-browser`` on the PATH).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import gzip
import itertools
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jigkit.db import create_engine, create_sessionmaker, session_scope
from websockets.asyncio.client import connect

from dmarc_dashboard.alerts import evaluate
from dmarc_dashboard.appconfig import load_config
from dmarc_dashboard.auth import WRITE_HEADER_VALUE
from dmarc_dashboard.config import Settings
from dmarc_dashboard.fetcher import Fetcher
from dmarc_dashboard.models import FetchRun, IpInfo, SenderLabel
from dmarc_dashboard.vault import load_vault

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"
#: How long the server, Chrome and the page each get to become ready, in seconds.
READY_TIMEOUT = 60.0
#: The demo account's credentials; the server lives only as long as the script.
LOGIN = "demo"
PASSWORD = "demo-password-1234"


@dataclass(frozen=True)
class Reporter:
    """An organisation that sends aggregate reports, and the share of the mail it sees."""

    org: str
    email: str
    share: float
    #: How often a day's report is sent at all, between 0 and 1.
    regularity: float = 1.0


REPORTERS = (
    Reporter("google.com", "noreply-dmarc-support@google.com", 0.52),
    Reporter("Enterprise Outlook", "dmarcreport@microsoft.com", 0.27),
    Reporter("Yahoo", "dmarchelp@yahooinc.com", 0.14),
    Reporter("Example Mail Co.", "reports@dmarc.mail.example", 0.07, regularity=0.7),
)


@dataclass(frozen=True)
class Source:
    """A sending address and what its lookups found."""

    ip: str
    ptr: str | None = None
    asn: int | None = None
    as_org: str | None = None
    country: str | None = None


@dataclass
class Stream:
    """One kind of mail for a domain: who sends it, how it authenticates, and how much of it.

    ``auth`` gives the record's authentication results for a day offset (days before the end,
    0 being the last day), so a sender can change part way through.
    """

    sources: tuple[Source, ...]
    daily: int
    envelope_from: str
    auth: Callable[[int], Auth]
    weekdays_only: bool = False
    #: Days (offsets) with this many messages instead of ``daily``.
    overrides: dict[int, int] = field(default_factory=dict)
    #: The first and last day offsets it sends on, inclusive.
    active: tuple[int, int] = (10_000, 0)


@dataclass(frozen=True)
class Auth:
    """A record's authentication results: DKIM signatures and SPF, and the DMARC verdicts."""

    dkim: tuple[tuple[str, str, str], ...]  # (domain, selector, result)
    spf: tuple[str, str]  # (domain, result)
    dkim_aligned: bool
    spf_aligned: bool


def google(domain: str) -> Auth:
    """Google Workspace sending as ``domain`` with its own key."""
    return Auth(((domain, "google", "pass"),), (domain, "pass"), True, True)


def ses(domain: str) -> Auth:
    """Amazon SES with easy DKIM and a custom MAIL FROM domain."""
    return Auth(
        ((domain, "x7kq2m4tq3", "pass"), ("amazonses.com", "224i4yxa5d", "pass")),
        (f"mail.{domain}", "pass"),
        True,
        True,
    )


def microsoft(domain: str, selector: str) -> Auth:
    """Microsoft 365 sending as ``domain``."""
    return Auth(((domain, selector, "pass"),), (domain, "pass"), True, True)


SPOOF_AUTH = Auth((), ("mail-delivery.example", "fail"), False, False)


def spoofers(octets: tuple[int, ...], v6: tuple[str, ...] = ()) -> tuple[Source, ...]:
    """Spoofing sources in 203.0.113.0/24 and 2001:db8::/32, on fictional networks."""
    networks = (
        (64496, "Example Hosting Ltd", "RU"),
        (64497, "Example Cloud Co.", "CN"),
        (64498, "Example Broadband SA", "BR"),
        (64499, "Example Telecom JSC", "VN"),
    )
    ips = [f"203.0.113.{octet}" for octet in octets] + list(v6)
    return tuple(Source(ip, None, *networks[index % len(networks)]) for index, ip in enumerate(ips))


def streams() -> dict[str, tuple[str, list[Stream]]]:
    """Every domain's published policy (as :func:`policy_on` reads it) and its mail."""
    google_ips = tuple(
        Source(f"192.0.2.{n}", f"mail-sor-f{n}.google.com", 15169, "GOOGLE", "US")
        for n in (10, 11, 12)
    )
    ses_ips = tuple(
        Source(f"198.51.100.{n}", f"a8-{n}.smtp-out.amazonses.com", 16509, "AMAZON-02", "US")
        for n in (20, 21)
    )
    microsoft_ips = tuple(
        Source(
            f"192.0.2.{n}",
            f"mail-db{n}.outbound.protection.outlook.com",
            8075,
            "MICROSOFT-CORP-MSN-AS-BLOCK",
            "IE",
        )
        for n in (50, 51, 52)
    )
    brevo = (Source("198.51.100.40", "r40.sender-sib.com", None, None, "FR"),)
    forwarder = (Source("198.51.100.70", "mx1.forwardemail.net", None, None, "US"),)
    sendgrid = (Source("198.51.100.90", None, 11377, "SENDGRID", "US"),)
    zendesk = (Source("198.51.100.110", None, None, "Zendesk, Inc.", "US"),)
    # Brevo signs with its own domain until its DKIM record for example.com is published.
    brevo_fixed = 26

    def brevo_auth(offset: int) -> Auth:
        if offset > brevo_fixed:
            return Auth(
                (("sendinblue.com", "mail", "pass"),), ("sender-sib.com", "pass"), False, False
            )
        return Auth((("example.com", "brevo1", "pass"),), ("sender-sib.com", "pass"), True, False)

    def forwarded(offset: int) -> Auth:
        # A mailing list that rewrites the subject now and then breaks the signature.
        result = "fail" if offset % 6 == 0 else "pass"
        return Auth(
            (("example.com", "google", result),),
            ("forwardemail.net", "pass"),
            result == "pass",
            False,
        )

    campaign = {12: 1850, 11: 2930, 10: 1240}
    return {
        "example.com": (
            "quarantine@18",
            [
                Stream(google_ips, 420, "example.com", lambda _o: google("example.com")),
                Stream(ses_ips, 260, "mail.example.com", lambda _o: ses("example.com")),
                Stream(brevo, 180, "sender-sib.com", brevo_auth, weekdays_only=True),
                Stream(forwarder, 16, "forwardemail.net", forwarded),
                Stream(
                    spoofers((5, 17, 23, 140), ("2001:db8:4::25",)),
                    9,
                    "mail-delivery.example",
                    lambda _o: SPOOF_AUTH,
                ),
                Stream(
                    spoofers((88, 89, 90)),
                    0,
                    "mail-delivery.example",
                    lambda _o: SPOOF_AUTH,
                    overrides=campaign,
                ),
                Stream(
                    (Source("2001:db8:77::10", None, 64500, "Example Datacenter GmbH", "DE"),),
                    38,
                    "invoices.example",
                    lambda _o: SPOOF_AUTH,
                    active=(1, 0),
                ),
            ],
        ),
        "example.org": (
            "reject",
            [
                Stream(
                    microsoft_ips,
                    310,
                    "example.org",
                    lambda o: microsoft("example.org", ("selector1", "selector2")[o // 20 % 2]),
                ),
                Stream(
                    sendgrid,
                    45,
                    "em123.example.org",
                    lambda _o: Auth(
                        (("example.org", "s1", "pass"), ("sendgrid.info", "smtpapi", "pass")),
                        ("em123.example.org", "pass"),
                        True,
                        True,
                    ),
                ),
                Stream(
                    spoofers((31, 47), ("2001:db8:9f::1",)),
                    14,
                    "mail-delivery.example",
                    lambda _o: SPOOF_AUTH,
                ),
            ],
        ),
        "example.net": (
            "none",
            [
                Stream(
                    (
                        Source(
                            "198.51.100.22",
                            "a8-22.smtp-out.amazonses.com",
                            16509,
                            "AMAZON-02",
                            "US",
                        ),
                    ),
                    70,
                    "mail.example.net",
                    lambda _o: ses("example.net"),
                ),
                Stream(
                    zendesk,
                    12,
                    "zendesk.com",
                    lambda _o: Auth(
                        (("zendesk.com", "zendesk1", "pass"),),
                        ("zendesk.com", "pass"),
                        False,
                        False,
                    ),
                    weekdays_only=True,
                ),
                Stream(spoofers((201,)), 3, "mail-delivery.example", lambda _o: SPOOF_AUTH),
            ],
        ),
    }


def policy_on(policy: str, offset: int) -> str:
    """The published ``p=`` on a day: ``quarantine@18`` is ``none`` until 18 days before the end."""
    if "@" in policy:
        later, since = policy.split("@")
        return later if offset <= int(since) else "none"
    return policy


def record_xml(
    source: Source, count: int, domain: str, envelope: str, auth: Auth, policy: str
) -> str:
    """One ``<record>``."""
    passed = auth.dkim_aligned or auth.spf_aligned
    disposition = "none" if passed or policy == "none" else policy
    reason = ""
    if not passed and policy != "none" and envelope == "forwardemail.net":
        disposition = "none"
        reason = "<reason><type>forwarded</type></reason>"
    dkim = "".join(
        f"<dkim><domain>{d}</domain><selector>{s}</selector><result>{r}</result></dkim>"
        for d, s, r in auth.dkim
    )
    return (
        "<record><row>"
        f"<source_ip>{source.ip}</source_ip><count>{count}</count>"
        f"<policy_evaluated><disposition>{disposition}</disposition>"
        f"<dkim>{'pass' if auth.dkim_aligned else 'fail'}</dkim>"
        f"<spf>{'pass' if auth.spf_aligned else 'fail'}</spf>{reason}</policy_evaluated>"
        f"</row><identifiers><header_from>{domain}</header_from>"
        f"<envelope_from>{envelope}</envelope_from></identifiers>"
        f"<auth_results>{dkim}<spf><domain>{auth.spf[0]}</domain>"
        f"<result>{auth.spf[1]}</result></spf></auth_results></record>"
    )


def write_reports(directory: Path, end: date, days: int) -> tuple[int, set[Source]]:
    """Write a gzipped report per reporter, domain and day; returns the count and the sources."""
    rng = random.Random(f"dmarc-dashboard-demo:{end.isoformat()}")
    plan = streams()
    written = 0
    sources: set[Source] = set()
    serial = itertools.count(1)
    for offset in range(days - 1, -1, -1):
        day = end - timedelta(days=offset)
        begin = datetime(day.year, day.month, day.day, tzinfo=UTC)
        weekend = day.weekday() >= 5
        for domain, (policy, mail) in plan.items():
            p = policy_on(policy, offset)
            for reporter in REPORTERS:
                if rng.random() > reporter.regularity:
                    continue
                records: list[str] = []
                for stream in mail:
                    first, last = stream.active
                    if not last <= offset <= first:
                        continue
                    if stream.weekdays_only and weekend:
                        continue
                    total = stream.overrides.get(offset, stream.daily)
                    total = round(total * (0.6 if weekend else 1.0) * rng.uniform(0.8, 1.2))
                    share = round(total * reporter.share * rng.uniform(0.85, 1.15))
                    if share <= 0:
                        continue
                    auth = stream.auth(offset)
                    for source, count in zip(
                        stream.sources, split(share, len(stream.sources), rng), strict=True
                    ):
                        if count:
                            sources.add(source)
                            records.append(
                                record_xml(source, count, domain, stream.envelope_from, auth, p)
                            )
                if not records:
                    continue
                start = int(begin.timestamp())
                stop = start + 86_399
                report_id = f"{start}.{next(serial)}"
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?><feedback><version>1.0</version>'
                    f"<report_metadata><org_name>{escape(reporter.org)}</org_name>"
                    f"<email>{reporter.email}</email><report_id>{report_id}</report_id>"
                    f"<date_range><begin>{start}</begin><end>{stop}</end></date_range>"
                    "</report_metadata><policy_published>"
                    f"<domain>{domain}</domain><adkim>r</adkim><aspf>r</aspf><p>{p}</p>"
                    f"<sp>{p}</sp><pct>100</pct></policy_published>"
                    + "".join(records)
                    + "</feedback>"
                )
                name = f"{reporter.org.replace(' ', '_')}!{domain}!{start}!{stop}.xml.gz"
                (directory / name).write_bytes(gzip.compress(xml.encode(), mtime=0))
                written += 1
    return written, sources


def split(total: int, parts: int, rng: random.Random) -> list[int]:
    """``total`` split unevenly into ``parts`` counts."""
    weights = [rng.uniform(0.5, 1.5) for _ in range(parts)]
    counts = [int(total * weight / sum(weights)) for weight in weights]
    counts[0] += total - sum(counts)
    return counts


def dkim_record(bits: int) -> str:
    """A DKIM record holding a fresh RSA public key of ``bits`` bits."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"


class DemoResolver:
    """The DNS checks' resolver over a fixed zone, so the demo asks no DNS server anything."""

    def __init__(self) -> None:
        strong, weak = dkim_record(2048), dkim_record(1024)
        rua = "rua=mailto:dmarc@example.com"
        self.txt_records: dict[str, list[str]] = {
            "_dmarc.example.com": [f"v=DMARC1; p=quarantine; {rua}; fo=1"],
            "_dmarc.example.org": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
            "_dmarc.example.net": ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
            "example.org._report._dmarc.example.com": ["v=DMARC1"],
            "example.net._report._dmarc.example.com": ["v=DMARC1"],
            "example.com": ["v=spf1 include:_spf.google.com include:spf.brevo.com ~all"],
            "mail.example.com": ["v=spf1 include:amazonses.com -all"],
            "example.org": ["v=spf1 include:spf.protection.outlook.com -all"],
            "em123.example.org": ["v=spf1 include:sendgrid.net -all"],
            "example.net": ["v=spf1 ?all"],
            "mail.example.net": ["v=spf1 include:amazonses.com -all"],
            "_spf.google.com": ["v=spf1 ip4:192.0.2.0/27 ~all"],
            "spf.brevo.com": ["v=spf1 ip4:198.51.100.32/28 ~all"],
            "amazonses.com": ["v=spf1 ip4:198.51.100.16/28 ip4:198.51.100.22 -all"],
            "spf.protection.outlook.com": ["v=spf1 ip4:192.0.2.48/28 -all"],
            "sendgrid.net": ["v=spf1 ip4:198.51.100.90 ~all"],
            "google._domainkey.example.com": [strong],
            "brevo1._domainkey.example.com": [strong],
            "x7kq2m4tq3._domainkey.example.com": [strong],
            "selector1._domainkey.example.org": [strong],
            "selector2._domainkey.example.org": [strong],
            "s1._domainkey.example.org": [weak],
            "x7kq2m4tq3._domainkey.example.net": [strong],
            "_mta-sts.example.com": ["v=STSv1; id=20260101"],
            "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
        }
        self.mx_records = {
            "example.com": ["aspmx.l.google.com"],
            "example.org": ["example-org.mail.protection.outlook.com"],
            "example.net": ["mx.example.net"],
        }

    async def txt(self, name: str) -> list[str]:
        """The TXT records at ``name``."""
        return self.txt_records.get(name.lower().rstrip("."), [])

    async def mx(self, name: str) -> list[str]:
        """The mail exchangers of ``name``."""
        return self.mx_records.get(name.lower().rstrip("."), [])

    async def addresses(self, name: str) -> list[str]:
        """Any name with an MX pointing at it has an address."""
        known = {host for hosts in self.mx_records.values() for host in hosts}
        return ["192.0.2.200"] if name.lower().rstrip(".") in known else []


class QuietSender:
    """A notification sender that sends nothing."""

    async def send(self, urls: list[str], title: str, body: str) -> bool:  # noqa: ARG002
        """Accept the notification without delivering it."""
        return True


#: The senders marked as the domains' own, and one marked as not.
LABELS = {
    "mailbox:google": True,
    "mailbox:microsoft": True,
    "esp:amazon-ses": True,
    "esp:brevo": True,
    "esp:sendgrid": True,
    "esp:zendesk": True,
    "asn:64497": False,
}


async def seed(settings: Settings, sources: set[Source], end: date) -> None:
    """Write the lookups, the mailbox, the labels and a fetch, then check DNS and raise alerts."""
    load_vault(settings.data_dir)
    engine = create_engine(settings.resolved_database_url)
    sessionmaker = create_sessionmaker(engine)
    now = datetime.now(UTC)
    try:
        async with session_scope(sessionmaker, write=True) as db:
            for source in sources:
                db.add(
                    IpInfo(
                        ip=source.ip,
                        ptr=source.ptr,
                        ptr_confirmed=source.ptr is not None,
                        asn=source.asn,
                        as_org=source.as_org,
                        country=source.country,
                        looked_up_at=now,
                    )
                )
            config = await load_config(db)
            config.mail_source = "imap"
            config.imap_host = "imap.example.com"
            config.imap_username = "dmarc@example.com"
            config.imap_password = "not-a-real-password"
            config.imap_folders = ["DMARC"]
            config.mail_status = "ok"
            config.mail_checked_at = now
            # The databases would be downloaded otherwise; the lookups above stand in for them.
            config.geoip_enabled = False
            config.rdns_enabled = False
            for key, legitimate in LABELS.items():
                db.add(SenderLabel(key=key, legitimate=legitimate))
            db.add(
                FetchRun(
                    started_at=now - timedelta(minutes=12),
                    finished_at=now - timedelta(minutes=12) + timedelta(seconds=4),
                    trigger="schedule",
                    status="ok",
                    messages=len(REPORTERS) * 3,
                    reports_new=len(REPORTERS) * 3,
                )
            )
        fetcher = Fetcher(
            settings,
            sessionmaker,
            dns_resolver=DemoResolver(),
            sender=QuietSender(),
            alerts=evaluate,
            heartbeat=settings.data_dir / "heartbeat",
        )
        try:
            await fetcher.check_dns()
            await fetcher.evaluate_alerts()
        finally:
            await fetcher.close()
    finally:
        await engine.dispose()
    print(f"demo: data up to {end.isoformat()}, {len(sources)} sources looked up")


def free_port() -> int:
    """A TCP port nothing on this machine is listening on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def chrome_binary() -> str:
    """The Chrome or Chromium to drive."""
    if os.environ.get("CHROME"):
        return os.environ["CHROME"]
    mac = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    if mac.exists():
        return str(mac)
    for name in ("google-chrome", "chromium", "chromium-browser"):
        if found := shutil.which(name):
            return found
    sys.exit("demo: no Chrome found; set CHROME to its binary")


def stop(process: subprocess.Popen[bytes] | None) -> None:
    """Stop ``process`` and everything it started (it leads its own process group)."""
    if process is None or process.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def wait_for(check: Any, what: str) -> Any:
    """Poll ``check`` until it returns something truthy, or give up after READY_TIMEOUT."""
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.25)
    sys.exit(f"demo: {what} did not become ready within {READY_TIMEOUT:.0f} seconds")


def server_up(base: str) -> bool:
    """Whether the server answers its health probe."""
    try:
        return httpx.get(f"{base}/api/health", timeout=2).status_code == 200
    except httpx.HTTPError:
        return False


class DevTools:
    """A minimal DevTools protocol client: one page, commands answered in order."""

    def __init__(self, socket_: Any) -> None:
        self.socket = socket_
        self.ids = itertools.count(1)
        self.session: str | None = None

    async def call(self, method: str, **params: Any) -> dict[str, Any]:
        """Send ``method`` (to the attached page, once there is one) and return its result."""
        number = next(self.ids)
        message: dict[str, Any] = {"id": number, "method": method, "params": params}
        if self.session and not method.startswith("Target."):
            message["sessionId"] = self.session
        await self.socket.send(json.dumps(message))
        while True:
            reply = json.loads(await self.socket.recv())
            if reply.get("id") == number:
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply.get("result", {})

    async def evaluate(self, expression: str) -> Any:
        """The value of a JavaScript expression in the page."""
        result = await self.call("Runtime.evaluate", expression=expression, returnByValue=True)
        return result.get("result", {}).get("value")


#: True once the overview shows its domain cards with their charts and nothing is loading.
READY = """(() => {
  const cards = document.querySelectorAll('.domain-card');
  return cards.length > 0
    && [...cards].every((card) => card.querySelector('svg'))
    && !document.body.innerText.includes('Loading')
    && !document.querySelector('.refreshing');
})()"""


async def capture(
    endpoint: str, base: str, cookies: dict[str, str], args: argparse.Namespace
) -> None:
    """Open the overview with the session ``cookies`` and save its screenshot (and DOM)."""
    async with connect(endpoint, max_size=None) as socket_:
        tools = DevTools(socket_)
        target = await tools.call("Target.createTarget", url="about:blank")
        attached = await tools.call(
            "Target.attachToTarget", targetId=target["targetId"], flatten=True
        )
        tools.session = attached["sessionId"]
        await tools.call("Page.enable")
        await tools.call("Network.enable")
        for name, value in cookies.items():
            await tools.call("Network.setCookie", name=name, value=value, url=base)
        await tools.call(
            "Emulation.setDeviceMetricsOverride",
            width=args.width,
            height=args.height,
            deviceScaleFactor=2,
            mobile=False,
        )
        await tools.call(
            "Emulation.setEmulatedMedia",
            features=[{"name": "prefers-color-scheme", "value": "light"}],
        )
        await tools.call("Page.navigate", url=f"{base}/#/")
        deadline = time.monotonic() + READY_TIMEOUT
        while not await tools.evaluate(READY):
            if time.monotonic() > deadline:
                text = await tools.evaluate("document.body.innerText")
                sys.exit(f"demo: the overview never finished loading; it shows:\n{text}")
            await asyncio.sleep(0.25)
        # Fonts and the last layout settle before the picture is taken.
        await tools.evaluate("document.fonts.ready.then(() => true)")
        await asyncio.sleep(1.0)
        shot = await tools.call("Page.captureScreenshot", format="png")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(base64.b64decode(shot["data"]))
        if args.dom:
            args.dom.write_text(await tools.evaluate("document.documentElement.outerHTML"))
        await tools.call("Target.closeTarget", targetId=target["targetId"])


def run(args: argparse.Namespace, work: Path) -> None:
    """Build, seed, serve and capture, inside the throwaway directory ``work``."""
    data = work / "data"
    incoming = work / "incoming"
    data.mkdir()
    incoming.mkdir()
    env = {
        **os.environ,
        "DATA_DIR": str(data),
        "ALEMBIC_DIR": str(BACKEND / "alembic"),
        "LOG_TO_FILE": "false",
        "LOG_LEVEL": "WARNING",
        "TZ": "UTC",
        "PYTHON": sys.executable,
    }
    static = args.static
    if static is None:
        static = work / "web"
        subprocess.run(
            [
                "npm",
                "--prefix",
                str(FRONTEND),
                "run",
                "build",
                "--",
                "--outDir",
                str(static),
                "--emptyOutDir",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=600,
        )
    subprocess.run([str(ROOT / "bin" / "migrate.sh")], check=True, env=env, timeout=300)
    count, sources = write_reports(incoming, args.end, args.days)
    print(f"demo: wrote {count} reports", flush=True)
    subprocess.run(
        [sys.executable, "-m", "dmarc_dashboard", "import", str(incoming)],
        check=True,
        env=env,
        timeout=600,
    )
    settings = Settings(data_dir=data, alembic_dir=BACKEND / "alembic", log_to_file=False)
    asyncio.run(seed(settings, sources, args.end))

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    server = chrome = None
    try:
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "dmarc_dashboard.api.app:create_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            env={**env, "STATIC_DIR": str(static)},
            start_new_session=True,
        )
        wait_for(lambda: server_up(base), "the server")
        made = httpx.post(
            f"{base}/api/setup",
            json={"name": "Demo", "login": LOGIN, "password": PASSWORD},
            headers={"X-Requested-With": WRITE_HEADER_VALUE},
            timeout=30,
        )
        made.raise_for_status()
        cookies = dict(made.cookies)

        profile = work / "chrome"
        chrome = subprocess.Popen(
            [
                chrome_binary(),
                "--headless=new",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--hide-scrollbars",
                "--force-device-scale-factor=2",
                f"--window-size={args.width},{args.height}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        active = profile / "DevToolsActivePort"
        lines = wait_for(
            lambda: (
                active.exists()
                and len(active.read_text().split()) >= 2
                and active.read_text().split()
            ),
            "Chrome",
        )
        asyncio.run(capture(f"ws://127.0.0.1:{lines[0]}{lines[1]}", base, cookies, args))
    finally:
        stop(chrome)
        stop(server)
    print(f"demo: wrote {args.out}")


def iso_day(text: str) -> date:
    """A day given as YYYY-MM-DD."""
    return date.fromisoformat(text)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """The command line."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "screenshot.png")
    parser.add_argument("--dom", type=Path, help="also save the captured page's DOM here")
    parser.add_argument("--end", type=iso_day, default=datetime.now(UTC).date() - timedelta(days=1))
    parser.add_argument("--days", type=int, default=45)
    parser.add_argument("--static", type=Path, help="a built interface, instead of building one")
    parser.add_argument("--width", type=int, default=1280)
    parser.add_argument("--height", type=int, default=860)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Render the screenshot; the throwaway directory is removed whatever happens."""
    args = parse_args(argv)
    args.out = args.out.resolve()
    work = Path(tempfile.mkdtemp(prefix="dmarc-dashboard-demo-"))
    try:
        run(args, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
