"""The logged-in user's own account: their name and password."""

from fastapi import APIRouter, HTTPException, status
from jigkit.auth import PasswordTooShort, hash_password, verify_password

from ...auth import SESSIONS
from .. import cookies
from ..deps import DbDep, SessionDep
from ..schemas import Me, MeUpdate, PasswordChange

router = APIRouter(prefix="/account", tags=["account"])


@router.put("")
async def update_account(body: MeUpdate, session: SessionDep) -> Me:
    """Change the user's name."""
    user = session.user
    user.name = body.name.strip()
    return cookies.describe(user)


@router.put("/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(body: PasswordChange, session: SessionDep, db: DbDep) -> None:
    """Change the password, given the current one, and log out every other browser."""
    user = session.user
    if not verify_password(user.password_hash, body.current):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "wrong_password")
    try:
        user.password_hash = hash_password(body.new)
    except PasswordTooShort:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "password_too_short") from None
    await SESSIONS.end_all(db, user.id, keep=session.id)
