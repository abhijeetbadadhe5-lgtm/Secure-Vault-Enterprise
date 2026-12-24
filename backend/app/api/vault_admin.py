"""Account administration. Administrators cannot open other users' files."""

import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from backend.app.api.auth import confirm_identity, get_current_session
from backend.app.api.validation import RecordId
from backend.app.api.vault_organizer import SIDE_DB, record_event_safely
from backend.app.database.user_repository import (
    list_accounts,
    register_user,
    update_account
)
from backend.app.security.history_seal import verify_history


def require_admin(session=Depends(get_current_session)):
    if session["role"] != "admin":
        raise HTTPException(
            status_code=403, detail="Administrator access required"
        )

    return session


router = APIRouter(
    prefix="/admin", tags=["Administration"],
    dependencies=[Depends(require_admin)]
)


class NewAccount(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    new_password: str = Field(min_length=1, max_length=1024)
    password: str = Field(min_length=1, max_length=1024)


class AccountUpdate(BaseModel):
    role: Literal["admin", "user"] | None = None
    disabled: bool | None = None
    password: str = Field(min_length=1, max_length=1024)


@router.get("/users")
def accounts():
    return {"users": list_accounts()}


@router.post("/users", status_code=201)
def create_account(
    request: NewAccount,
    http_request: Request,
    session=Depends(require_admin)
):
    confirm_identity(session, request.password, http_request)

    try:
        user_id = register_user(
            request.username.strip(), request.new_password
        )
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from None

    record_event_safely(session["user_id"], "account_created")

    return {"id": user_id, "username": request.username.strip()}


@router.patch("/users/{user_id}")
def change_account(
    user_id: RecordId,
    request: AccountUpdate,
    http_request: Request,
    session=Depends(require_admin)
):
    """Change a role, or disable an account and end its sessions."""

    if user_id == session["user_id"]:
        raise HTTPException(
            status_code=409, detail="You cannot change your own account here"
        )

    confirm_identity(session, request.password, http_request)

    try:
        changed = update_account(user_id, request.role, request.disabled)
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from None

    if not changed:
        raise HTTPException(status_code=404, detail="Account not found")

    record_event_safely(session["user_id"], "account_changed")
    record_event_safely(user_id, "account_changed_by_admin")

    return {"id": user_id, "changed": True}


@router.get("/history-check")
def check_history():
    """Verify that nobody edited or removed activity records."""

    try:
        return verify_history(SIDE_DB)
    except (sqlite3.Error, RuntimeError):
        raise HTTPException(
            status_code=503, detail="The history cannot be checked"
        ) from None
