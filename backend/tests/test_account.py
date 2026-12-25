"""The logged-in user's own account."""

import httpx
from conftest import PASSWORD


async def test_the_name_can_be_changed(client: httpx.AsyncClient, user) -> None:
    response = await client.put("/api/account", json={"name": " Ana Silva "})

    assert response.json() == {"id": 1, "name": "Ana Silva", "login": "ana"}


async def test_a_new_password_logs_out_every_other_browser(client, user, new_client) -> None:
    async with new_client() as phone:
        await phone.post("/api/auth/login", json={"login": "ana", "password": PASSWORD})
        wrong = await client.put(
            "/api/account/password", json={"current": "nope", "new": "a new password"}
        )
        short = await client.put(
            "/api/account/password", json={"current": PASSWORD, "new": "short"}
        )
        changed = await client.put(
            "/api/account/password", json={"current": PASSWORD, "new": "a new password"}
        )

        assert (wrong.status_code, wrong.json()["detail"]) == (403, "wrong_password")
        assert (short.status_code, short.json()["detail"]) == (422, "password_too_short")
        assert changed.status_code == 204
        assert (await phone.get("/api/auth/me")).status_code == 401
        assert (await client.get("/api/auth/me")).status_code == 200
