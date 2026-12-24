"""Trash: list, restore and permanently delete a user's own files."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.api.auth import get_current_user
from backend.app.api.validation import RecordId
from backend.app.api.vault_binary import BinaryCiphertextMissing
from backend.app.api.vault_organizer import record_event_safely
from backend.app.security.vault_lifecycle import CiphertextMissing
from backend.app.services import vault_files


router = APIRouter(prefix="/vault/trash", tags=["Trash"])
Kind = Literal["document", "binary"]


@router.get("")
def list_trash(user=Depends(get_current_user)):
    return {"items": vault_files.list_trash(user["user_id"])}


@router.post("/{kind}/{file_id}/restore")
def restore(kind: Kind, file_id: RecordId, user=Depends(get_current_user)):
    owner = user["user_id"]

    if not vault_files.set_trashed(kind, owner, file_id, False):
        raise HTTPException(status_code=404, detail="File not found in trash")

    record_event_safely(owner, f"{kind}_restored", file_id)

    return {"kind": kind, "id": file_id, "restored": True}


@router.delete("/{kind}/{file_id}")
def delete_forever(
    kind: Kind,
    file_id: RecordId,
    discard_missing: bool = Query(default=False),
    user=Depends(get_current_user)
):
    owner = user["user_id"]

    try:
        deleted = vault_files.delete_forever(
            kind, owner, file_id, discard_missing
        )
    except (CiphertextMissing, BinaryCiphertextMissing):
        raise HTTPException(
            status_code=409,
            detail="Encrypted file is missing; confirm to remove the record"
        ) from None
    except Exception:
        raise HTTPException(
            status_code=503, detail="Safe deletion is unavailable"
        ) from None

    if not deleted:
        raise HTTPException(status_code=404, detail="File not found in trash")

    record_event_safely(owner, f"{kind}_deleted", file_id)

    return {"kind": kind, "id": file_id, "deleted": True}
