"""The conditions that hold now, gathered from DNS checks, the fetcher's runs and the reports.

Each gatherer reads; none writes. Keys are built from what identifies the condition and nothing
that changes while it lasts, such as a count or the time it was seen, so one condition keeps one
alert. A condition tied to a day, such as a spike in failures on that day, has the day in its key.
Ignored domains raise nothing.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..appconfig import mailbox_configured, read_config, unreadable_secrets
from ..dnsstate import latest_dns_checks
from ..models import Domain, FetchRun, Report, User
from ..thresholds import resolve
from .engine import Condition, day_name

#: DNS findings at these severities raise alerts; information does not.
ALERTING_SEVERITIES = {"problem", "warning"}
#: DNS changes that suggest someone weakened the domain's protection.
SUSPICIOUS_CHANGES = {"dmarc_policy_weakened"}


def _finding_key(domain: str, finding: dict[str, Any], prefix: str) -> str:
    """The key of a DNS finding, telling apart one finding per DKIM selector."""
    detail = finding.get("detail") or {}
    selector = detail.get("selector")
    suffix = f":{selector}" if selector else ""
    return f"{prefix}:{domain}:{finding['code']}{suffix}"


async def dns_conditions(db: AsyncSession) -> list[Condition]:
    """Problems and warnings in each domain's latest DNS check, and changes since the one before.

    A change holds until the next check, which compares with this one and so no longer sees it.
    """
    conditions: list[Condition] = []
    for domain, check in await latest_dns_checks(db, followed_only=True):
        for finding in check.result.get("findings", []):
            if finding.get("severity") not in ALERTING_SEVERITIES:
                continue
            conditions.append(
                Condition(
                    key=_finding_key(domain, finding, "dns"),
                    kind="actionable",
                    code=finding["code"],
                    domain=domain,
                    title=f"{domain}: {finding['message']}",
                    details={"severity": finding["severity"], **(finding.get("detail") or {})},
                )
            )
        for change in check.changes:
            conditions.append(
                Condition(
                    key=_finding_key(domain, change, "dns-change"),
                    kind="suspicious" if change["code"] in SUSPICIOUS_CHANGES else "actionable",
                    code=change["code"],
                    domain=domain,
                    title=f"{domain}: {change['message']}",
                    details=change.get("detail") or {},
                )
            )
    return conditions


async def operational_conditions(db: AsyncSession, now: datetime) -> list[Condition]:
    """Whether reports keep arriving and the fetcher can read the mailbox."""
    config = await read_config(db)
    values = resolve(config.alert_thresholds)
    conditions: list[Condition] = []
    unreadable = await unreadable_secrets(db, config)

    if "notify_url" in unreadable:
        conditions.append(
            Condition(
                key="notify:url_unreadable",
                kind="operational",
                code="notify_url_unreadable",
                domain=None,
                title=(
                    "The saved notification URL could not be decrypted, because the key file "
                    "changed; enter it again in the settings."
                ),
            )
        )
    if "imap_password" in unreadable:
        conditions.append(
            Condition(
                key="mailbox:password_unreadable",
                kind="operational",
                code="mailbox_password_unreadable",
                domain=None,
                title=(
                    "The saved mailbox password could not be decrypted, because the key file "
                    "changed; enter it again in the settings."
                ),
            )
        )
        return conditions

    if not mailbox_configured(config):
        if (await db.execute(select(func.count()).select_from(User))).scalar_one():
            conditions.append(
                Condition(
                    key="mailbox:not_configured",
                    kind="operational",
                    code="mailbox_not_configured",
                    domain=None,
                    title="No mailbox is set up, so no reports are being fetched.",
                )
            )
        return conditions

    if config.mail_status == "auth_failed":
        conditions.append(
            Condition(
                key="mailbox:auth_failed",
                kind="operational",
                code="mailbox_auth_failed",
                domain=None,
                title=f"The mailbox refused the login: {config.mail_error or 'no reason given'}",
            )
        )

    failures = int(values["fetch_failures"])
    recent = list(
        (
            await db.execute(
                select(FetchRun.status, FetchRun.error)
                .where(FetchRun.status.in_(("ok", "failed")))
                .order_by(FetchRun.started_at.desc(), FetchRun.id.desc())
                .limit(failures)
            )
        ).all()
    )
    if len(recent) == failures and all(status == "failed" for status, _ in recent):
        conditions.append(
            Condition(
                key="fetch:failing",
                kind="operational",
                code="fetch_failing",
                domain=None,
                title=f"The last {failures} fetches failed; the latest said: {recent[0][1]}",
                details={"failures": failures},
            )
        )

    days = int(values["no_report_days"])
    rows = await db.execute(
        select(Domain.name, func.max(Report.end))
        .join(Report)
        .where(Domain.ignored.is_(False))
        .group_by(Domain.name)
    )
    for domain, last in rows:
        if now - last >= timedelta(days=days):
            conditions.append(
                Condition(
                    key=f"reports:{domain}:missing",
                    kind="operational",
                    code="reports_missing",
                    domain=domain,
                    title=(
                        f"{domain}: no report has covered the last {days} days; the latest "
                        f"ended {day_name(last)}."
                    ),
                    details={"last_report_end": last.isoformat(), "days": days},
                )
            )
    return conditions


async def gather(db: AsyncSession, now: datetime) -> list[Condition]:
    """Every condition that holds now."""
    from .reports import report_conditions

    return [
        *await dns_conditions(db),
        *await operational_conditions(db, now),
        *await report_conditions(db, now),
    ]
