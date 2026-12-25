"""The fetcher's API: how its rounds went, and asking it to work now."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from jigkit.db import session_scope
from sqlalchemy import select

from dmarc_dashboard.appconfig import load_config
from dmarc_dashboard.config import Settings
from dmarc_dashboard.models import FetchRequest, FetchRun, MailCursor, MailSeen
from dmarc_dashboard.vault import KEY_FILE, VAULT

pytestmark = pytest.mark.usefixtures("no_network")

#: When the tests' rounds started.
START = datetime(2026, 6, 1, tzinfo=UTC)
PASSWORD = "app password 1"
MAILBOX = {
    "host": "imap.example.com",
    "username": "reports@example.com",
    "password": PASSWORD,
    "folders": ["INBOX"],
}


async def requests(app: FastAPI) -> list[tuple[str, bool]]:
    """Every fetch request, as ``(kind, done)``, oldest first."""
    async with session_scope(app.state.services.sessionmaker) as db:
        rows = (await db.execute(select(FetchRequest).order_by(FetchRequest.id))).scalars()
        return [(row.kind, row.done_at is not None) for row in rows]


@pytest.mark.parametrize(
    ("method", "path"), [("GET", "/api/fetcher"), ("POST", "/api/fetcher/requests")]
)
async def test_every_route_needs_a_login(new_client, app, method: str, path: str) -> None:
    async with new_client() as anonymous:
        response = await anonymous.request(method, path, json={"kind": "fetch"})
    assert response.status_code == 401
    assert await requests(app) == []


async def test_a_new_installation(client: httpx.AsyncClient, user) -> None:
    body = (await client.get("/api/fetcher")).json()

    assert body == {
        "configured": False,
        "password_unreadable": False,
        "mail_status": None,
        "mail_error": None,
        "mail_checked_at": None,
        "fetch_interval_minutes": 30,
        "pending": [],
        "runs": [],
        "messages": [],
        "folders": [],
    }


async def test_a_configured_mailbox_keeps_its_password_in(client, user) -> None:
    assert (await client.put("/api/settings/mailbox", json=MAILBOX)).status_code == 200

    response = await client.get("/api/fetcher")

    assert response.json()["configured"] is True
    assert PASSWORD not in response.text


async def test_a_password_saved_under_a_lost_key_is_said_to_be_unreadable(
    client, user, settings: Settings
) -> None:
    assert (await client.put("/api/settings/mailbox", json=MAILBOX)).status_code == 200
    VAULT.configure("a key that encrypted nothing here")
    try:
        body = (await client.get("/api/fetcher")).json()
    finally:
        VAULT.load(settings.data_dir / KEY_FILE)

    assert (body["configured"], body["password_unreadable"]) == (False, True)
    assert (await client.get("/api/fetcher")).json()["password_unreadable"] is False


async def test_the_status_lists_runs_messages_folders_and_pending(client, user, app) -> None:
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        config = await load_config(db)
        config.mail_status = "auth_failed"
        config.mail_error = "login refused"
        config.mail_checked_at = START
        config.fetch_interval_minutes = 15
        db.add_all(
            FetchRun(
                started_at=START + timedelta(minutes=n),
                trigger="schedule",
                status="ok",
                messages=n,
            )
            for n in range(25)
        )
        # Started at the same moment as the newest: the higher id comes first.
        db.add(FetchRun(started_at=START + timedelta(minutes=24), trigger="request"))
        db.add_all(
            MailSeen(
                folder="INBOX",
                uidvalidity=1,
                uid=n,
                subject=f"Report {n}",
                outcome="imported",
                reports=1,
                seen_at=START + timedelta(seconds=n),
            )
            for n in range(60)
        )
        db.add_all(
            [
                MailCursor(folder="INBOX", uidvalidity=1, last_uid=59),
                MailCursor(folder="DMARC", uidvalidity=7, last_uid=3),
            ]
        )
        db.add_all(
            [
                FetchRequest(kind="fetch"),
                FetchRequest(kind="fetch"),
                FetchRequest(kind="dns", done_at=START),
            ]
        )

    body = (await client.get("/api/fetcher")).json()

    assert body["configured"] is False
    assert (body["mail_status"], body["mail_error"]) == ("auth_failed", "login refused")
    assert body["mail_checked_at"].startswith("2026-06-01T00:00:00")
    assert body["fetch_interval_minutes"] == 15
    # A kind once however often it was asked; done requests are not pending.
    assert body["pending"] == ["fetch"]
    assert len(body["runs"]) == 20
    assert [run["trigger"] for run in body["runs"][:2]] == ["request", "schedule"]
    assert body["runs"][0]["status"] == "running"
    assert body["runs"][1]["messages"] == 24
    assert len(body["messages"]) == 50
    assert body["messages"][0]["uid"] == 59
    assert body["messages"][-1]["uid"] == 10
    assert [(f["folder"], f["last_uid"]) for f in body["folders"]] == [("DMARC", 3), ("INBOX", 59)]


async def test_pending_kinds_are_sorted(client, user, app) -> None:
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        db.add_all([FetchRequest(kind="fetch"), FetchRequest(kind="dns")])

    assert (await client.get("/api/fetcher")).json()["pending"] == ["dns", "fetch"]


async def test_a_request_is_added_once_while_pending(client, user, app) -> None:
    first = await client.post("/api/fetcher/requests", json={"kind": "fetch"})
    second = await client.post("/api/fetcher/requests", json={"kind": "fetch"})
    other = await client.post("/api/fetcher/requests", json={"kind": "dns"})

    assert first.status_code == second.status_code == other.status_code == 202
    assert await requests(app) == [("fetch", False), ("dns", False)]
    assert (await client.get("/api/fetcher")).json()["pending"] == ["dns", "fetch"]


async def test_a_done_request_does_not_stop_a_new_one(client, user, app) -> None:
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        db.add(FetchRequest(kind="dns", done_at=START))

    await client.post("/api/fetcher/requests", json={"kind": "dns"})

    assert await requests(app) == [("dns", True), ("dns", False)]


@pytest.mark.parametrize("body", [{"kind": "import"}, {"kind": "FETCH"}, {}, {"kind": None}])
async def test_an_unknown_request_is_refused(client, user, app, body: dict) -> None:
    response = await client.post("/api/fetcher/requests", json=body)

    assert response.status_code == 422
    assert await requests(app) == []
