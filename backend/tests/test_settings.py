"""The settings page's API: the mailbox, alerts and lookups, and that secrets stay in."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import date

import httpx
import pytest
from fastapi import FastAPI
from jigkit.testing.notify import RecordingSender
from sqlalchemy import select, text

from dmarc_dashboard.mail.base import FolderCount, MailAuthError, MailError
from dmarc_dashboard.models import FetchRequest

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
        json={**MAILBOX, "password": None, "port": 143, "security": "starttls"},
    )
    tested = await client.post("/api/settings/mailbox/test", json={**MAILBOX, "password": None})

    assert again.json()["password_set"] is True
    assert (again.json()["port"], again.json()["security"]) == (143, "starttls")
    assert tested.json()["ok"] is True
    assert mailbox.configs[-1].password == "app password 1"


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
            {"folder": "INBOX", "exists": True, "candidates": 5},
            {"folder": "Missing", "exists": False, "candidates": 7},
        ],
    }
    assert (await client.get("/api/settings")).json()["mailbox"]["configured"] is False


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
