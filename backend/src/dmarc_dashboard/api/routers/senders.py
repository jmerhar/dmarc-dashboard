"""Labelling senders: a better name, and whether their mail is one's own."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field

from ...models import SenderLabel
from ..deps import DbDep, get_user

router = APIRouter(prefix="/senders", tags=["senders"], dependencies=[Depends(get_user)])

#: A sender's key, in the query string: it holds ``:`` and ``/``, which a path segment cannot carry
#: through a proxy that refuses encoded slashes (Apache's default). It fits the key column.
Key = Annotated[str, Query(min_length=1, max_length=255)]


class LabelIn(BaseModel):
    #: None or blank keeps the identified name.
    name: str | None = Field(None, max_length=200)
    #: True for one's own sender, False for one that must not send, None for undecided.
    legitimate: bool | None = None


class LabelOut(BaseModel):
    key: str
    name: str | None
    legitimate: bool | None


@router.put("")
async def label_sender(key: Key, body: LabelIn, db: DbDep) -> LabelOut:
    """Name a sender and say whether it is legitimate; a label with neither is removed."""
    label = await db.get(SenderLabel, key)
    name = (body.name or "").strip() or None
    if name is None and body.legitimate is None:
        if label is not None:
            await db.delete(label)
        return LabelOut(key=key, name=None, legitimate=None)
    if label is None:
        label = SenderLabel(key=key)
        db.add(label)
    label.name = name
    label.legitimate = body.legitimate
    await db.flush()
    return LabelOut(key=key, name=name, legitimate=body.legitimate)


@router.delete("", status_code=status.HTTP_204_NO_CONTENT)
async def unlabel_sender(key: Key, db: DbDep) -> None:
    """Forget what was decided about a sender."""
    label = await db.get(SenderLabel, key)
    if label is not None:
        await db.delete(label)
