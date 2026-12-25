"""What the latest DNS checks found, as the alerts and the interface read it."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .dns_checks import DmarcParseError, parse_dmarc
from .models import DnsCheck, Domain


async def latest_dns_checks(
    db: AsyncSession, domain_ids: list[int] | None = None
) -> list[tuple[str, DnsCheck]]:
    """Each domain's most recent DNS check, with the domain's name, by name."""
    latest = select(DnsCheck.domain_id, func.max(DnsCheck.id).label("id")).group_by(
        DnsCheck.domain_id
    )
    if domain_ids is not None:
        latest = latest.where(DnsCheck.domain_id.in_(domain_ids))
    newest = latest.subquery()
    rows = await db.execute(
        select(Domain.name, DnsCheck)
        .join(newest, newest.c.domain_id == Domain.id)
        .join(DnsCheck, DnsCheck.id == newest.c.id)
        .order_by(Domain.name)
    )
    return [(name, check) for name, check in rows.all()]


def published_policy(check: DnsCheck) -> dict[str, Any] | None:
    """The policy tags of the DMARC record a check found; None without a readable record."""
    record = check.result.get("dmarc_record")
    if not record:
        return None
    try:
        parsed = parse_dmarc(record)
    except DmarcParseError:
        return None
    return {
        "p": parsed.p,
        "sp": parsed.sp,
        "np": parsed.np,
        "pct": parsed.pct,
        "adkim": parsed.adkim,
        "aspf": parsed.aspf,
    }
