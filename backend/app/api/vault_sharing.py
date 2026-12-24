"""Share files read-only with other accounts of this vault, until a deadline."""

import time
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from backend.app.api.auth import get_current_user
from backend.app.api.validation import RecordId, SQLITE_MAX_INTEGER
from backend.app.api.vault_organizer import record_event_safely
from backend.app.database.share_repository import (
    get_received_share,
    list_shares,
    remove_share,
    save_share
)
from backend.app.services import vault_files


router = APIRouter(prefix="/vault/shares", tags=["Sharing"])
MAX_HOURS = 30 * 24


class ShareRequest(BaseModel):
    kind: Literal["document", "binary"]
    file_id: int = Field(ge=1, le=SQLITE_MAX_INTEGER)
    username: str = Field(min_length=1, max_length=100)
    hours: int = Field(default=24, ge=1, le=MAX_HOURS)


@router.get("")
def shares(user=Depends(get_current_user)):
    """List active shares. Files that no longer exist are left out."""

    given, received = [], []

    for share in list_shares(user["user_id"]):
        file = vault_files.find_file(
            share["kind"], share["owner_id"], share["file_id"]
        )

        if file is None:
            continue

        item = {
            "id": share["id"], "kind": share["kind"],
            "filename": file["filename"], "size_bytes": file["size_bytes"],
            "expires_at": share["expires_at"]
        }

        if share["owner_id"] == user["user_id"]:
            given.append(item | {"username": share["recipient"]})
        else:
            received.append(item | {"username": share["owner"]})

    return {"given": given, "received": received}


@router.post("", status_code=201)
def share_file(request: ShareRequest, user=Depends(get_current_user)):
    owner = user["user_id"]

    if vault_files.find_file(request.kind, owner, request.file_id) is None:
        raise HTTPException(status_code=404, detail="File not found")

    expires_at = int(time.time()) + request.hours * 3600
    share_id = save_share(
        request.kind, request.file_id, owner, request.username.strip(),
        expires_at
    )

    if share_id is None:
        raise HTTPException(
            status_code=404, detail="No other active account has that name"
        )

    record_event_safely(owner, f"{request.kind}_shared", request.file_id)

    return {"id": share_id, "expires_at": expires_at}


@router.delete("/{share_id}", status_code=204)
def end_share(share_id: RecordId, user=Depends(get_current_user)):
    if not remove_share(share_id, user["user_id"]):
        raise HTTPException(status_code=404, detail="Share not found")

    record_event_safely(user["user_id"], "share_ended")


@router.get("/{share_id}/download")
def download_shared(share_id: RecordId, user=Depends(get_current_user)):
    share = get_received_share(share_id, user["user_id"])

    if share is None:
        raise HTTPException(status_code=404, detail="Share not found")

    kind, owner, file_id = share["kind"], share["owner_id"], share["file_id"]
    file = vault_files.find_file(kind, owner, file_id)

    if file is None:
        raise HTTPException(status_code=404, detail="Share not found")

    try:
        content = vault_files.read_file(kind, owner, file_id)
    except LookupError:
        raise HTTPException(status_code=404, detail="File not found") from None
    except Exception:
        raise HTTPException(
            status_code=503, detail="File is unavailable"
        ) from None

    # The owner can see that a shared file was opened.
    record_event_safely(owner, f"{kind}_opened_by_recipient", file_id)

    name = quote(file["filename"], safe="")

    return Response(
        content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{name}"}
    )
