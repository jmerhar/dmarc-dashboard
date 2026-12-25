"""Adding passkeys to an account, and logging in with one, on jigkit.auth.passkeys."""

from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from jigkit.auth.passkeys import (
    Party,
    PasskeyRejected,
    authentication_options,
    clear_ceremony,
    hold_ceremony,
    new_user_handle,
    parse_login,
    registration_options,
    request_party,
    verify_login,
    verify_registration,
)
from sqlalchemy import select

from ...auth import CEREMONY_COOKIE, CEREMONY_PATH, SESSIONS
from ...models import Passkey, utcnow
from .. import cookies
from ..deps import DbDep, ServicesDep, SessionDep, client_address
from ..schemas import Me, PasskeyIn, PasskeyLogin, PasskeyOut

router = APIRouter(prefix="/auth", tags=["passkeys"])

#: The name the site goes by on a person's device when they add a passkey.
RP_NAME = "DMARC Dashboard"


def _party(request: Request, services: Any) -> Party:
    return request_party(request, services.settings.public_url)


def _hold(response: Response, request: Request, services: Any, key: str) -> None:
    hold_ceremony(
        response,
        request,
        key,
        name=CEREMONY_COOKIE,
        path=CEREMONY_PATH,
        secure=services.settings.cookie_secure,
    )


@router.get("/passkeys")
async def list_passkeys(session: SessionDep, db: DbDep) -> list[PasskeyOut]:
    """The passkeys on this user's account."""
    rows = await db.execute(
        select(Passkey).where(Passkey.user_id == session.user_id).order_by(Passkey.created_at)
    )
    return [PasskeyOut.model_validate(row) for row in rows.scalars()]


@router.post("/passkeys/options")
async def passkey_options(
    request: Request, response: Response, session: SessionDep, db: DbDep, services: ServicesDep
) -> dict[str, Any]:
    """Start adding a passkey: the options a browser hands its authenticator."""
    user = session.user
    if user.webauthn_handle is None:
        user.webauthn_handle = new_user_handle()
    owned = (
        await db.execute(select(Passkey.credential_id).where(Passkey.user_id == user.id))
    ).scalars()
    options = registration_options(
        _party(request, services),
        rp_name=RP_NAME,
        user_handle=user.webauthn_handle,
        user_name=user.login,
        display_name=user.name,
        exclude=owned,
    )
    _hold(response, request, services, services.ceremonies.start(options.challenge, user.id))
    return options.public_key


@router.post("/passkeys", status_code=status.HTTP_201_CREATED)
async def add_passkey(
    body: PasskeyIn, request: Request, session: SessionDep, db: DbDep, services: ServicesDep
) -> PasskeyOut:
    """Finish adding a passkey, from the authenticator's answer to the challenge."""
    ceremony = services.ceremonies.finish(request.cookies.get(CEREMONY_COOKIE))
    if ceremony is None or ceremony.owner_id != session.user_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "passkey_expired")
    try:
        verified = verify_registration(
            _party(request, services), body.credential, ceremony.challenge
        )
    except PasskeyRejected:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "passkey_rejected") from None
    existing = await db.execute(
        select(Passkey.id).where(Passkey.credential_id == verified.credential_id)
    )
    if existing.first() is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "passkey_exists")
    passkey = Passkey(
        user_id=session.user_id,
        credential_id=verified.credential_id,
        public_key=verified.public_key,
        sign_count=verified.sign_count,
        transports=verified.transports,
        label=body.label,
    )
    db.add(passkey)
    await db.flush()
    return PasskeyOut.model_validate(passkey)


@router.delete("/passkeys/{passkey_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_passkey(passkey_id: int, session: SessionDep, db: DbDep) -> None:
    """Remove one of this user's passkeys; it can no longer log in."""
    passkey = await db.get(Passkey, passkey_id)
    if passkey is None or passkey.user_id != session.user_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not_found")
    await db.delete(passkey)


@router.post("/passkey-login/options")
async def passkey_login_options(
    request: Request, response: Response, services: ServicesDep
) -> dict[str, Any]:
    """Start logging in with a passkey. Names nobody: the authenticator offers whichever of its
    passkeys belong to this site."""
    options = authentication_options(_party(request, services))
    _hold(response, request, services, services.ceremonies.start(options.challenge, None))
    return options.public_key


@router.post("/passkey-login")
async def log_in_with_passkey(
    body: PasskeyLogin, request: Request, response: Response, db: DbDep, services: ServicesDep
) -> Me:
    """Finish logging in with a passkey, and start a session as its owner.

    Every refusal counts against the address's failed logins, as a wrong password does.
    """
    address = client_address(request)
    if services.throttle.blocked(address):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too_many_attempts")
    ceremony = services.ceremonies.finish(request.cookies.get(CEREMONY_COOKIE))
    if ceremony is None or ceremony.owner_id is not None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "passkey_expired")
    try:
        answer = parse_login(body.credential)
    except PasskeyRejected:
        services.throttle.failed(address)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "passkey_rejected") from None
    passkey = (
        await db.execute(select(Passkey).where(Passkey.credential_id == answer.credential_id))
    ).scalar_one_or_none()
    handle = answer.user_handle
    if passkey is None or (handle and handle != passkey.user.webauthn_handle):
        services.throttle.failed(address)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "passkey_unknown")
    try:
        passkey.sign_count = verify_login(
            _party(request, services),
            answer,
            ceremony.challenge,
            public_key=passkey.public_key,
            sign_count=passkey.sign_count,
        )
    except PasskeyRejected:
        services.throttle.failed(address)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "passkey_rejected") from None
    services.throttle.succeeded(address)
    passkey.last_used_at = utcnow()
    token = await SESSIONS.open(db, passkey.user_id, request.headers.get("user-agent", ""))
    cookies.issue(response, request, services.settings, token)
    clear_ceremony(response, name=CEREMONY_COOKIE, path=CEREMONY_PATH)
    return cookies.describe(passkey.user, services.settings)
