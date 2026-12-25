"""The policy reporters saw against the policy DNS publishes now.

Reporters echo the DMARC record they found, so after a change the reports lag by a day or two;
a difference that lasts longer means a receiver resolves an old or different record, or the
record changed back. The published side comes from the caller as the parsed record's tags
(``p``, ``sp``, ``np``, ``pct``, ``adkim``, ``aspf``), and both sides are compared with RFC
7489's defaults filled in.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Domain
from .common import Policy, PolicyRow, Scope, load_policies


@dataclass(frozen=True)
class Difference:
    """A policy field reporters saw with a different value than DNS publishes."""

    field: str
    reported: str | int
    published: str | int


@dataclass(frozen=True)
class PolicyMismatch:
    """One domain's reported policy against its published one."""

    domain_id: int
    domain: str
    #: The policy the latest report saw, when it began, and who sent it; None without reports.
    reported: Policy | None
    reported_at: datetime | None
    reporter: str | None
    #: The published policy; None when the caller had none to compare.
    published: Policy | None
    differences: list[Difference]
    mismatch: bool
    #: Reporters whose own latest report saw something other than the published policy.
    stale_reporters: list[str]


def published_policy(tags: Mapping[str, Any]) -> Policy:
    """The effective policy for a parsed record's tags; ``pct`` may be a number or its text."""
    pct = tags.get("pct")
    return Policy.of(
        tags.get("p"),
        tags.get("sp"),
        tags.get("np"),
        int(pct) if pct is not None else None,
        tags.get("adkim"),
        tags.get("aspf"),
    )


def compare(
    domain_id: int,
    domain: str,
    rows: list[PolicyRow],
    tags: Mapping[str, Any] | None,
) -> PolicyMismatch:
    """One domain's comparison, from its policy rows in :meth:`PolicyRow.sort_key` order."""
    latest = rows[-1] if rows else None
    reported = latest.policy if latest else None
    published = published_policy(tags) if tags is not None else None
    differences: list[Difference] = []
    stale: list[str] = []
    if reported is not None and published is not None:
        differences = [
            Difference(item.name, getattr(reported, item.name), getattr(published, item.name))
            for item in fields(Policy)
            if getattr(reported, item.name) != getattr(published, item.name)
        ]
        per_reporter = {row.org_name: row.policy for row in rows}
        stale = sorted(org for org, policy in per_reporter.items() if policy != published)
    return PolicyMismatch(
        domain_id=domain_id,
        domain=domain,
        reported=reported,
        reported_at=latest.begin if latest else None,
        reporter=latest.org_name if latest else None,
        published=published,
        differences=differences,
        mismatch=bool(differences),
        stale_reporters=stale,
    )


async def policy_mismatches(
    db: AsyncSession,
    published: Mapping[int, Mapping[str, Any] | None],
    scope: Scope | None = None,
) -> list[PolicyMismatch]:
    """Each domain in ``published`` (by id) compared with its reports in ``scope``, by name.

    A domain whose tags are None, because nothing was published or checked, is listed without
    a comparison.
    """
    ids = list(published)
    scope = scope or Scope()
    window = Scope(ids, scope.since, scope.until)
    rows_by_domain: dict[int, list[PolicyRow]] = {domain_id: [] for domain_id in ids}
    for row in await load_policies(db, window):
        rows_by_domain[row.domain_id].append(row)
    query = select(Domain.id, Domain.name).where(Domain.id.in_(ids)).order_by(Domain.name)
    return [
        compare(domain_id, name, rows_by_domain[domain_id], published[domain_id])
        for domain_id, name in (await db.execute(query)).all()
    ]
