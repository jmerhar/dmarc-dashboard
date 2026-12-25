"""The alerts' API: listing and counting them, and acknowledging one to stop it asking."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from jigkit.db import session_scope
from sqlalchemy import select

from dmarc_dashboard.models import Alert, Domain, User

pytestmark = pytest.mark.usefixtures("no_network")

#: When the tests' alerts were first seen.
SEEN = datetime(2026, 6, 1, tzinfo=UTC)


async def add_alerts(app: FastAPI, *specs: tuple[str, str]) -> list[int]:
    """Alerts of ``(title, status)``, each seen an hour after the one before; their ids.

    The first is about example.com, the rest about no domain.
    """
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        domain = Domain(name="example.com")
        db.add(domain)
        await db.flush()
        rows = []
        for n, (title, status) in enumerate(specs):
            seen = SEEN + timedelta(hours=n)
            rows.append(
                Alert(
                    key=f"key-{n}",
                    kind="actionable",
                    code="test",
                    domain_id=domain.id if n == 0 else None,
                    title=title,
                    details={"n": n},
                    status=status,
                    first_seen=seen,
                    last_seen=seen,
                    resolved_at=seen if status == "resolved" else None,
                )
            )
        db.add_all(rows)
        await db.flush()
        return [row.id for row in rows]


async def stored(app: FastAPI, alert_id: int) -> Alert:
    """The alert's row as the database holds it."""
    async with session_scope(app.state.services.sessionmaker) as db:
        return await db.get(Alert, alert_id)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/alerts"),
        ("GET", "/api/alerts/counts"),
        ("POST", "/api/alerts/1/acknowledge"),
        ("POST", "/api/alerts/1/unacknowledge"),
    ],
)
async def test_every_route_needs_a_login(new_client, app, method: str, path: str) -> None:
    [alert_id] = await add_alerts(app, ("open", "open"))
    async with new_client() as anonymous:
        assert (await anonymous.request(method, path)).status_code == 401
    assert (await stored(app, alert_id)).status == "open"


async def test_no_alerts(client: httpx.AsyncClient, user) -> None:
    assert (await client.get("/api/alerts")).json() == []


async def test_the_list_shows_active_alerts_newest_first(client, user, app) -> None:
    await add_alerts(app, ("first", "open"), ("second", "acknowledged"), ("third", "resolved"))

    body = (await client.get("/api/alerts")).json()

    assert [a["title"] for a in body] == ["second", "first"]
    first = body[1]
    assert (first["domain"], first["kind"], first["code"]) == ("example.com", "actionable", "test")
    assert first["details"] == {"n": 0}
    assert first["resolved_at"] is first["notified_at"] is None
    assert body[0]["domain"] is None


@pytest.mark.parametrize(
    ("show", "titles"),
    [
        ("active", ["second", "first"]),
        ("resolved", ["third"]),
        ("all", ["third", "second", "first"]),
    ],
)
async def test_the_list_shows_what_is_asked(client, user, app, show, titles) -> None:
    await add_alerts(app, ("first", "open"), ("second", "acknowledged"), ("third", "resolved"))

    body = (await client.get("/api/alerts", params={"show": show})).json()

    assert [a["title"] for a in body] == titles


async def test_an_unknown_show_is_refused(client: httpx.AsyncClient, user) -> None:
    assert (await client.get("/api/alerts", params={"show": "open"})).status_code == 422


async def test_alerts_seen_at_once_order_by_id(client, user, app) -> None:
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        db.add_all(
            Alert(key=f"k{n}", kind="operational", code="c", title=f"t{n}", last_seen=SEEN)
            for n in range(3)
        )

    body = (await client.get("/api/alerts")).json()

    assert [a["title"] for a in body] == ["t2", "t1", "t0"]


@pytest.mark.parametrize(("limit", "count"), [(2, 2), (0, 1), (-5, 1), (5000, 4)])
async def test_the_limit_is_clamped(client, user, app, limit: int, count: int) -> None:
    await add_alerts(app, *[(f"a{n}", "open") for n in range(4)])

    body = (await client.get("/api/alerts", params={"limit": limit})).json()

    assert len(body) == count


async def test_the_limit_has_a_ceiling(client, user, app) -> None:
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        db.add_all(
            Alert(key=f"k{n}", kind="operational", code="c", title="t", last_seen=SEEN)
            for n in range(1001)
        )

    body = (await client.get("/api/alerts", params={"limit": 5000})).json()

    assert len(body) == 1000


async def test_acknowledging_an_alert(client, user, app) -> None:
    [alert_id] = await add_alerts(app, ("open", "open"))

    response = await client.post(f"/api/alerts/{alert_id}/acknowledge")

    assert response.status_code == 200
    assert response.json()["status"] == "acknowledged"
    row = await stored(app, alert_id)
    async with session_scope(app.state.services.sessionmaker) as db:
        ana = (await db.execute(select(User).where(User.login == "ana"))).scalar_one()
    assert (row.status, row.acknowledged_by) == ("acknowledged", ana.id)
    # It stays in the active list, and a second acknowledgement changes nothing.
    assert [a["status"] for a in (await client.get("/api/alerts")).json()] == ["acknowledged"]
    again = await client.post(f"/api/alerts/{alert_id}/acknowledge")
    assert again.json()["status"] == "acknowledged"


async def test_a_resolved_alert_cannot_be_acknowledged(client, user, app) -> None:
    [alert_id] = await add_alerts(app, ("gone", "resolved"))

    response = await client.post(f"/api/alerts/{alert_id}/acknowledge")

    assert response.status_code == 409
    assert response.json()["detail"] == "resolved"
    row = await stored(app, alert_id)
    assert (row.status, row.acknowledged_by) == ("resolved", None)


async def test_unacknowledging_opens_it_again(client, user, app) -> None:
    [alert_id] = await add_alerts(app, ("open", "open"))
    await client.post(f"/api/alerts/{alert_id}/acknowledge")

    response = await client.post(f"/api/alerts/{alert_id}/unacknowledge")

    assert response.status_code == 200
    assert response.json()["status"] == "open"
    row = await stored(app, alert_id)
    assert (row.status, row.acknowledged_by) == ("open", None)


@pytest.mark.parametrize("status", ["open", "resolved"])
async def test_unacknowledging_leaves_others_alone(client, user, app, status: str) -> None:
    [alert_id] = await add_alerts(app, ("alert", status))

    response = await client.post(f"/api/alerts/{alert_id}/unacknowledge")

    assert response.status_code == 200
    assert response.json()["status"] == status
    assert (await stored(app, alert_id)).status == status


@pytest.mark.parametrize("action", ["acknowledge", "unacknowledge"])
async def test_a_missing_alert_is_404(client, user, action: str) -> None:
    response = await client.post(f"/api/alerts/999/{action}")

    assert response.status_code == 404
    assert response.json()["detail"] == "not_found"


async def test_acknowledging_needs_the_write_header(new_client, user, app) -> None:
    [alert_id] = await add_alerts(app, ("open", "open"))
    async with new_client() as browser:
        login = await browser.post(
            "/api/auth/login", json={"login": "ana", "password": "correct horse battery"}
        )
        assert login.status_code == 200, login.text
        browser.headers.clear()
        response = await browser.post(f"/api/alerts/{alert_id}/acknowledge")

    assert response.status_code == 403
    assert (await stored(app, alert_id)).status == "open"


async def test_counts_leave_out_resolved_alerts_and_ignored_domains(client, user, app) -> None:
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        followed = Domain(name="example.com")
        ignored = Domain(name="example.net", ignored=True)
        db.add_all([followed, ignored])
        await db.flush()
        specs = [
            ("actionable", "open", followed.id),
            ("actionable", "open", None),
            ("suspicious", "open", followed.id),
            ("operational", "open", None),
            ("suspicious", "acknowledged", followed.id),
            ("operational", "acknowledged", None),
            ("actionable", "resolved", followed.id),
            ("actionable", "open", ignored.id),
            ("suspicious", "acknowledged", ignored.id),
        ]
        db.add_all(
            Alert(
                key=f"key-{n}",
                kind=kind,
                code="test",
                domain_id=domain_id,
                title="t",
                details={},
                status=status,
                first_seen=SEEN,
                last_seen=SEEN,
            )
            for n, (kind, status, domain_id) in enumerate(specs)
        )

    response = await client.get("/api/alerts/counts")

    assert response.status_code == 200
    assert response.json() == {
        "open": 4,
        "acknowledged": 2,
        "by_kind": {"actionable": 2, "suspicious": 1, "operational": 1},
    }


async def test_counts_without_alerts_are_zero(client, user) -> None:
    body = (await client.get("/api/alerts/counts")).json()

    assert body == {
        "open": 0,
        "acknowledged": 0,
        "by_kind": {"actionable": 0, "suspicious": 0, "operational": 0},
    }
