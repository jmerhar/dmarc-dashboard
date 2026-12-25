"""The senders' API: naming a sender, and saying whether its mail is one's own."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from analysis_helpers import Builder, record
from fastapi import FastAPI
from jigkit.db import session_scope
from jigkit.models import utcnow
from sqlalchemy import select

from dmarc_dashboard.models import SenderLabel

pytestmark = pytest.mark.usefixtures("no_network")

#: Keys as the sender identification makes them, with the ``:`` and ``/`` they can hold.
KEYS = ["net:192.0.2.0/24", "asn:64496", "ptr:mail.example.net", "net:2001:db8::/48"]


async def labels(app: FastAPI) -> dict[str, tuple[str | None, bool | None]]:
    """Every label, as ``{key: (name, legitimate)}``."""
    async with session_scope(app.state.services.sessionmaker) as db:
        rows = (await db.execute(select(SenderLabel))).scalars()
        return {row.key: (row.name, row.legitimate) for row in rows}


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
async def test_every_route_needs_a_login(new_client, app, method: str) -> None:
    async with new_client() as anonymous:
        response = await anonymous.request(
            method,
            "/api/senders",
            params={"key": "asn:64496"},
            json={"name": "Mail", "legitimate": True},
        )
    assert response.status_code == 401
    assert await labels(app) == {}


@pytest.mark.parametrize("key", KEYS)
async def test_labelling_a_sender(client: httpx.AsyncClient, user, app, key: str) -> None:
    response = await client.put(
        "/api/senders", params={"key": key}, json={"name": " Our mail ", "legitimate": True}
    )

    assert response.status_code == 200
    assert response.json() == {"key": key, "name": "Our mail", "legitimate": True}
    assert await labels(app) == {key: ("Our mail", True)}


async def test_the_key_travels_in_the_query_string(client, user, app) -> None:
    await client.put("/api/senders?key=net%3A192.0.2.0%2F24", json={"legitimate": False})

    assert await labels(app) == {"net:192.0.2.0/24": (None, False)}


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
async def test_a_missing_key_is_refused(client, user, app, method) -> None:
    response = await client.request(method, "/api/senders", json={"legitimate": True})

    assert response.status_code == 422
    assert await labels(app) == {}


async def test_a_key_in_the_path_is_not_a_route(client, user, app) -> None:
    response = await client.put("/api/senders/asn:64496", json={"legitimate": True})

    assert response.status_code in (404, 405)
    assert await labels(app) == {}


async def test_a_label_is_updated_in_place(client, user, app) -> None:
    await client.put(
        "/api/senders", params={"key": "asn:64496"}, json={"name": "Mail", "legitimate": True}
    )

    response = await client.put(
        "/api/senders", params={"key": "asn:64496"}, json={"name": "", "legitimate": False}
    )

    assert response.json() == {"key": "asn:64496", "name": None, "legitimate": False}
    assert await labels(app) == {"asn:64496": (None, False)}


@pytest.mark.parametrize("name", [None, "", "   "])
async def test_clearing_both_removes_the_label(client, user, app, name) -> None:
    await client.put(
        "/api/senders", params={"key": "asn:64496"}, json={"name": "Mail", "legitimate": True}
    )

    response = await client.put(
        "/api/senders", params={"key": "asn:64496"}, json={"name": name, "legitimate": None}
    )

    assert response.status_code == 200
    assert response.json() == {"key": "asn:64496", "name": None, "legitimate": None}
    assert await labels(app) == {}


async def test_clearing_a_sender_never_labelled_adds_nothing(client, user, app) -> None:
    response = await client.put("/api/senders", params={"key": "asn:64496"}, json={})

    assert response.status_code == 200
    assert await labels(app) == {}


async def test_a_name_alone_is_a_label(client, user, app) -> None:
    await client.put("/api/senders", params={"key": "asn:64496"}, json={"name": "Mail"})

    assert await labels(app) == {"asn:64496": ("Mail", None)}


async def test_a_long_name_is_refused(client, user, app) -> None:
    response = await client.put(
        "/api/senders", params={"key": "asn:64496"}, json={"name": "x" * 201}
    )

    assert response.status_code == 422
    assert await labels(app) == {}


async def test_forgetting_a_label(client, user, app) -> None:
    await client.put("/api/senders", params={"key": "net:192.0.2.0/24"}, json={"legitimate": True})
    await client.put("/api/senders", params={"key": "asn:64496"}, json={"legitimate": True})

    response = await client.delete("/api/senders", params={"key": "net:192.0.2.0/24"})

    assert response.status_code == 204
    assert await labels(app) == {"asn:64496": (None, True)}


async def test_forgetting_a_missing_label_is_fine(client, user, app) -> None:
    response = await client.delete("/api/senders", params={"key": "asn:64496"})

    assert response.status_code == 204
    assert await labels(app) == {}


async def test_a_label_names_the_sender_in_the_domain_view(client, user, app) -> None:
    recent = utcnow() - timedelta(days=2)
    async with session_scope(app.state.services.sessionmaker, write=True) as db:
        await Builder(db).report("example.com", record("192.0.2.10", 5), begin=recent)

    def sender(body: dict) -> dict:
        """The domain's one sender."""
        [only] = body["senders"]
        return only

    before = sender((await client.get("/api/domains/example.com")).json())
    assert before["key"] == "net:192.0.2.0/24"
    assert (before["label_name"], before["legitimate"]) == (None, None)

    await client.put(
        "/api/senders",
        params={"key": "net:192.0.2.0/24"},
        json={"name": "Office", "legitimate": True},
    )
    labelled = sender((await client.get("/api/domains/example.com")).json())
    assert (labelled["name"], labelled["label_name"], labelled["legitimate"]) == (
        "Office",
        "Office",
        True,
    )
    assert labelled["guessed_name"] == before["name"]

    await client.delete("/api/senders", params={"key": "net:192.0.2.0/24"})
    forgotten = sender((await client.get("/api/domains/example.com")).json())
    assert (forgotten["name"], forgotten["legitimate"]) == (before["name"], None)


@pytest.mark.parametrize("key", ["", "x" * 256])
@pytest.mark.parametrize("method", ["PUT", "DELETE"])
async def test_a_key_that_names_no_sender_is_refused(client, user, app, method, key) -> None:
    response = await client.request(
        method, "/api/senders", params={"key": key}, json={"legitimate": True}
    )

    assert response.status_code == 422
    assert await labels(app) == {}


async def test_the_longest_key_fits(client, user, app) -> None:
    key = "ptr:" + "x" * 251

    assert (
        await client.put("/api/senders", params={"key": key}, json={"legitimate": True})
    ).status_code == 200
    assert await labels(app) == {key: (None, True)}
