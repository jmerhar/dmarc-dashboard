"""The settings page's API: the mailbox, alerts and lookups, and that secrets stay in."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import date

import httpx
import pytest
from fastapi import FastAPI
from jigkit.db import create_engine, create_sessionmaker, session_scope
from jigkit.testing.notify import RecordingSender
from sqlalchemy import select, text

from dmarc_dashboard.config import Settings
from dmarc_dashboard.mail.base import FolderCount, MailAuthError, MailError
from dmarc_dashboard.models import FetchRequest, MailCursor
from dmarc_dashboard.vault import KEY_FILE, VAULT

MAILBOX = {
    "host": " imap.example.com ",
    "username": " reports@example.com ",
    "password": "app password 1",
    "folders": ["INBOX", " DMARC ", " "],
    "fetch_since": "2026-01-01",
}


class FakeMailbox:
    """Answers a connection test as a server would, or fails as told."""

    def __init__(self, failure: Exception | None = None) -> None:
        self.failure = failure
        self.configs = []

    def __call__(self, config):
        self.configs.append(config)
        return self

    @contextmanager
    def open(self):
        if self.failure:
            raise self.failure
        yield self

    def count(self, folders, since):
        assert since == date(2026, 1, 1)
        return [FolderCount(f, exists=f != "Missing", candidates=len(f)) for f in folders]


@pytest.fixture
def mailbox(app: FastAPI) -> FakeMailbox:
    """The mailbox connection tests open."""
    fake = FakeMailbox()
    app.state.services.mailbox = fake
    return fake


async def test_settings_need_a_login(new_client) -> None:
    async with new_client() as anonymous:
        assert (await anonymous.get("/api/settings")).status_code == 401


async def test_a_new_installation_has_no_mailbox(client: httpx.AsyncClient, user) -> None:
    settings = (await client.get("/api/settings")).json()

    assert settings["mailbox"]["configured"] is False
    assert settings["mailbox"]["password_set"] is False
    assert settings["mailbox"]["folders"] == ["INBOX"]
    assert settings["alerts"]["notify_url_set"] is False
    assert {t["name"] for t in settings["alerts"]["thresholds"]} >= {"warn_rate", "no_report_days"}
    assert settings["enrichment"]["geoip_enabled"] is True
    assert "DB-IP" in settings["enrichment"]["attribution"]


async def test_saving_the_mailbox_keeps_the_password_in(client, user, app: FastAPI) -> None:
    saved = await client.put("/api/settings/mailbox", json=MAILBOX)

    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["configured"] is True
    assert (body["host"], body["username"]) == ("imap.example.com", "reports@example.com")
    assert body["folders"] == ["INBOX", "DMARC"]
    assert body["password_set"] is True
    assert "app password 1" not in saved.text
    assert "app password 1" not in (await client.get("/api/settings")).text

    async with app.state.services.engine.connect() as connection:
        stored = (await connection.execute(text("SELECT imap_password FROM app_config"))).scalar()
        requests = (await connection.execute(select(FetchRequest.kind))).scalars().all()
    assert stored and "app password 1" not in stored
    assert requests == ["fetch"]


async def test_saving_again_without_a_password_keeps_the_old_one(client, user, mailbox) -> None:
    await client.put("/api/settings/mailbox", json=MAILBOX)
    again = await client.put(
        "/api/settings/mailbox",
        json={**MAILBOX, "password": None, "host": "IMAP.example.com", "folders": ["Reports"]},
    )
    tested = await client.post("/api/settings/mailbox/test", json={**MAILBOX, "password": None})

    assert again.json()["password_set"] is True
    assert again.json()["folders"] == ["Reports"]
    assert tested.json()["ok"] is True
    assert mailbox.configs[-1].password == "app password 1"


@pytest.mark.parametrize(
    "change",
    [
        {"host": "attacker.example"},
        {"port": 143},
        {"security": "starttls"},
        {"username": "someone@example.com"},
    ],
)
async def test_the_saved_password_goes_only_to_its_own_server(
    client, user, mailbox, change: dict
) -> None:
    await client.put("/api/settings/mailbox", json=MAILBOX)
    body = {**MAILBOX, **change, "password": None}

    tested = await client.post("/api/settings/mailbox/test", json=body)
    saved = await client.put("/api/settings/mailbox", json=body)
    given = await client.put("/api/settings/mailbox", json={**body, "password": "other"})

    assert (tested.status_code, tested.json()["detail"]) == (422, "password_required")
    assert (saved.status_code, saved.json()["detail"]) == (422, "password_required")
    assert mailbox.configs == []
    assert given.status_code == 200


async def cursors(app: FastAPI) -> list[str]:
    """The folders the fetcher has a cursor for."""
    async with session_scope(app.state.services.sessionmaker) as db:
        return list((await db.execute(select(MailCursor.folder))).scalars())


async def add_cursor(app: FastAPI) -> None:
    """Pretend the fetcher has read INBOX up to some message."""
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        db.add(MailCursor(folder="INBOX", uidvalidity=7, last_uid=40))


@pytest.mark.parametrize(
    ("change", "forgets"),
    [
        ({"folders": ["INBOX", "Other"], "port": 143}, False),
        ({"host": "IMAP.EXAMPLE.COM"}, False),
        ({"host": "imap.elsewhere.example"}, True),
        ({"username": "other@example.com"}, True),
    ],
)
async def test_another_mailbox_is_read_from_its_start(
    client, user, app: FastAPI, change: dict, forgets: bool
) -> None:
    await client.put("/api/settings/mailbox", json=MAILBOX)
    await add_cursor(app)

    saved = await client.put("/api/settings/mailbox", json={**MAILBOX, **change})

    assert saved.status_code == 200, saved.text
    assert await cursors(app) == ([] if forgets else ["INBOX"])


async def test_a_first_save_needs_a_password(client, user) -> None:
    response = await client.put("/api/settings/mailbox", json={**MAILBOX, "password": None})
    assert (response.status_code, response.json()["detail"]) == (422, "password_required")


async def test_bad_search_criteria_are_refused(client, user) -> None:
    response = await client.put("/api/settings/mailbox", json={**MAILBOX, "search": "FROM é"})
    assert response.status_code == 422
    assert "search" in response.json()["detail"]


async def test_moving_needs_a_folder(client, user) -> None:
    refused = await client.put("/api/settings/mailbox", json={**MAILBOX, "after_fetch": "move"})
    moved = await client.put(
        "/api/settings/mailbox",
        json={**MAILBOX, "after_fetch": "move", "after_fetch_folder": " Done "},
    )
    read = await client.put(
        "/api/settings/mailbox",
        json={**MAILBOX, "after_fetch": "read", "after_fetch_folder": "Done"},
    )

    assert refused.status_code == 422
    assert moved.json()["after_fetch_folder"] == "Done"
    assert read.json()["after_fetch_folder"] is None


async def test_a_connection_test_counts_the_folders(client, user, mailbox) -> None:
    response = await client.post(
        "/api/settings/mailbox/test", json={**MAILBOX, "folders": ["INBOX", "Missing"]}
    )

    assert response.json() == {
        "ok": False,
        "auth_failed": False,
        "problem": None,
        "folders": [
            {"folder": "INBOX", "exists": True, "candidates": 5, "target": False},
            {"folder": "Missing", "exists": False, "candidates": 7, "target": False},
        ],
    }
    assert (await client.get("/api/settings")).json()["mailbox"]["configured"] is False


@pytest.mark.parametrize(
    ("target", "folders", "ok"),
    [
        (" Done ", [("INBOX", False), ("Done", True)], True),
        ("INBOX", [("INBOX", True)], True),
        ("Missing", [("INBOX", False), ("Missing", True)], False),
    ],
)
async def test_a_connection_test_checks_the_folder_messages_move_to(
    client, user, mailbox, target: str, folders: list, ok: bool
) -> None:
    body = {**MAILBOX, "folders": ["INBOX"], "after_fetch": "move", "after_fetch_folder": target}
    response = await client.post("/api/settings/mailbox/test", json=body)

    assert response.json()["ok"] is ok
    assert [(f["folder"], f["target"]) for f in response.json()["folders"]] == folders


async def test_a_folder_named_for_moving_is_not_checked_when_messages_stay(
    client, user, mailbox
) -> None:
    body = {**MAILBOX, "folders": ["INBOX"], "after_fetch": "read", "after_fetch_folder": "Done"}
    response = await client.post("/api/settings/mailbox/test", json=body)

    assert [f["folder"] for f in response.json()["folders"]] == ["INBOX"]


async def test_an_empty_password_is_no_mailbox(client, user) -> None:
    saved = await client.put("/api/settings/mailbox", json={**MAILBOX, "password": ""})

    assert (saved.json()["configured"], saved.json()["password_set"]) == (False, False)
    again = await client.put("/api/settings/mailbox", json={**MAILBOX, "password": None})
    assert (again.status_code, again.json()["detail"]) == (422, "password_required")


@pytest.fixture
def lose_the_key(settings: Settings) -> Iterator[Callable[[], None]]:
    """Replace the vault's key, as a lost or regenerated key file would; the old one comes back."""
    yield lambda: VAULT.configure("a key that encrypted nothing here")
    VAULT.load(settings.data_dir / KEY_FILE)


async def test_secrets_stored_under_a_lost_key_are_asked_for_again(
    client, user, mailbox, lose_the_key
) -> None:
    await client.put("/api/settings/mailbox", json=MAILBOX)
    await client.put("/api/settings/alerts", json={"notify_url": "ntfy://a.example/x"})
    lose_the_key()

    settings = (await client.get("/api/settings")).json()
    tested = await client.post("/api/settings/mailbox/test", json={**MAILBOX, "password": None})
    test_sent = await client.post("/api/settings/alerts/test", json={})

    box = settings["mailbox"]
    assert (box["configured"], box["password_set"], box["password_unreadable"]) == (
        False,
        False,
        True,
    )
    assert box["status"] == "password_unreadable"
    assert "key file" in box["error"]
    assert settings["alerts"]["notify_url_unreadable"] is True
    assert settings["alerts"]["notify_url_set"] is False
    assert (tested.status_code, tested.json()["detail"]) == (422, "password_required")
    assert (test_sent.status_code, test_sent.json()["detail"]) == (404, "notifications_off")

    kept = await client.put("/api/settings/alerts", json={"notify_url": None})
    assert kept.json()["notify_url_unreadable"] is True
    cleared = await client.put("/api/settings/alerts", json={"notify_url": ""})
    assert (cleared.json()["notify_url_unreadable"], cleared.json()["notify_url_set"]) == (
        False,
        False,
    )
    entered = await client.put("/api/settings/mailbox", json=MAILBOX)
    url = await client.put("/api/settings/alerts", json={"notify_url": "ntfy://b.example/y"})
    assert (entered.json()["configured"], entered.json()["password_unreadable"]) == (True, False)
    assert entered.json()["status"] is None
    assert url.json()["notify_url_unreadable"] is False


@pytest.mark.parametrize(
    ("failure", "auth_failed"),
    [(MailAuthError("refused"), True), (MailError("unreachable"), False)],
)
async def test_a_connection_test_says_why_it_failed(
    client, user, mailbox, failure: Exception, auth_failed: bool
) -> None:
    mailbox.failure = failure
    response = await client.post("/api/settings/mailbox/test", json=MAILBOX)

    assert response.json()["ok"] is False
    assert response.json()["auth_failed"] is auth_failed
    assert response.json()["problem"] == str(failure)


async def test_alerts_keep_the_url_in_and_hide_its_secrets(client, user, app: FastAPI) -> None:
    url = "ntfys://user:s3cret@ntfy.example.com/dmarc"
    saved = await client.put(
        "/api/settings/alerts",
        json={"notify_url": url, "notify_resolved": True, "thresholds": {"no_report_days": 5}},
    )

    assert saved.status_code == 200, saved.text
    assert "s3cret" not in saved.text
    assert saved.json()["notify_url_set"] is True
    assert saved.json()["notify_resolved"] is True
    days = next(t for t in saved.json()["thresholds"] if t["name"] == "no_report_days")
    assert (days["value"], days["default"]) == (5, 3)

    kept = await client.put("/api/settings/alerts", json={"notify_url": None})
    assert kept.json()["notify_url_set"] is True
    cleared = await client.put("/api/settings/alerts", json={"notify_url": " "})
    assert cleared.json()["notify_url_set"] is False
    assert cleared.json()["notify_url"] is None


async def test_unknown_thresholds_are_refused(client, user) -> None:
    response = await client.put("/api/settings/alerts", json={"thresholds": {"nope": 1}})
    assert (response.status_code, response.json()["detail"]) == (422, "unknown threshold 'nope'")


async def test_a_test_notification_goes_to_the_given_or_saved_url(
    client, user, sender: RecordingSender
) -> None:
    missing = await client.post("/api/settings/alerts/test", json={})
    given = await client.post(
        "/api/settings/alerts/test", json={"notify_url": "ntfy://a.example/x"}
    )
    await client.put("/api/settings/alerts", json={"notify_url": "ntfy://b.example/y"})
    saved = await client.post("/api/settings/alerts/test", json={})
    sender.accept = False
    failed = await client.post("/api/settings/alerts/test", json={})

    assert (missing.status_code, missing.json()["detail"]) == (404, "notifications_off")
    assert (given.status_code, saved.status_code) == (204, 204)
    assert [sent.urls for sent in sender.sent][:2] == [
        ["ntfy://a.example/x"],
        ["ntfy://b.example/y"],
    ]
    assert "Ana" in sender.sent[0].body
    assert (failed.status_code, failed.json()["detail"]) == (502, "notification_failed")


async def write_meanwhile(settings: Settings, entered: asyncio.Event | threading.Event) -> float:
    """Wait until a slow request is under way, then write as the fetcher would; the seconds taken.

    A write held up by the request's lock waits out SQLite's busy timeout and raises.
    """
    if isinstance(entered, threading.Event):
        assert await asyncio.to_thread(entered.wait, 5)
    else:
        await asyncio.wait_for(entered.wait(), 5)
    engine = create_engine(settings.resolved_database_url)
    try:
        start = time.monotonic()
        async with session_scope(create_sessionmaker(engine), write=True) as db:
            db.add(FetchRequest(kind="dns"))
        return time.monotonic() - start
    finally:
        await engine.dispose()


async def test_a_connection_test_leaves_the_database_free_for_writes(
    client, user, mailbox, settings: Settings
) -> None:
    entered, release = threading.Event(), threading.Event()
    real_open = mailbox.open

    @contextmanager
    def slow_open():
        entered.set()
        release.wait(10)
        with real_open() as session:
            yield session

    mailbox.open = slow_open
    request = asyncio.create_task(client.post("/api/settings/mailbox/test", json=MAILBOX))
    try:
        took = await write_meanwhile(settings, entered)
    finally:
        release.set()
    assert (await request).json()["ok"] is True
    assert took < 2


async def test_a_test_notification_leaves_the_database_free_for_writes(
    client, user, app: FastAPI, settings: Settings
) -> None:
    entered, release = asyncio.Event(), asyncio.Event()

    class SlowSender:
        async def send(self, urls, title, body, *, body_format="text") -> bool:
            entered.set()
            await asyncio.wait_for(release.wait(), 10)
            return True

    app.state.services.sender = SlowSender()
    request = asyncio.create_task(
        client.post("/api/settings/alerts/test", json={"notify_url": "ntfy://a.example/x"})
    )
    try:
        took = await write_meanwhile(settings, entered)
    finally:
        release.set()
    assert (await request).status_code == 204
    assert took < 2


async def test_lookups_can_be_turned_off(client, user) -> None:
    response = await client.put(
        "/api/settings/enrichment", json={"geoip_enabled": False, "rdns_enabled": False}
    )
    assert (response.json()["geoip_enabled"], response.json()["rdns_enabled"]) == (False, False)
    assert (await client.get("/api/settings")).json()["enrichment"]["rdns_enabled"] is False


async def test_reading_the_settings_saves_nothing(client, user, app: FastAPI) -> None:
    await client.get("/api/settings")
    async with app.state.services.engine.connect() as connection:
        rows = (await connection.execute(text("SELECT count(*) FROM app_config"))).scalar()
    assert rows == 0


async def test_the_network_tests_leave_a_stale_session_for_the_next_request(
    client, user, mailbox, app: FastAPI
) -> None:
    """Extending a session is a write, which a read-only endpoint does not make."""
    stale = "2000-01-01 00:00:00.000000"
    async with app.state.services.engine.begin() as connection:
        await connection.execute(text(f"UPDATE session SET last_seen_at = '{stale}'"))

    await client.post("/api/settings/mailbox/test", json=MAILBOX)
    await client.post("/api/settings/alerts/test", json={"notify_url": "ntfy://a.example/x"})
    async with app.state.services.engine.connect() as connection:
        kept = (await connection.execute(text("SELECT last_seen_at FROM session"))).scalar()
    await client.get("/api/settings")
    async with app.state.services.engine.connect() as connection:
        extended = (await connection.execute(text("SELECT last_seen_at FROM session"))).scalar()

    assert str(kept).startswith("2000-01-01")
    assert not str(extended).startswith("2000-01-01")
