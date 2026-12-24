
import jwt

from fastapi import Depends
from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials
)

from backend.app.security.tokens import (
    create_access_token,
    decode_access_token,
    get_token_secret,
    TOKEN_LIFETIME_SECONDS
)

from backend.app.database.user_repository import get_user_by_id


from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from backend.app.database.user_repository import (
    authenticate_user,
    change_password
)
from backend.app.database.session_repository import (
    create_session,
    end_all_sessions,
    end_session,
    is_session_active,
    renew_session
)
from backend.app.database.two_factor_repository import (
    enable_two_factor,
    get_two_factor,
    remove_two_factor,
    save_pending_secret,
    use_recovery_code,
    use_step
)
from backend.app.security import two_factor
from backend.app.security.login_limiter import LoginLimiter


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)
    code: str | None = Field(default=None, max_length=64)


class PasswordConfirmation(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    code: str | None = Field(default=None, max_length=64)


class TwoFactorCode(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


login_limiter = LoginLimiter()
MAX_SESSION_SECONDS = 8 * 60 * 60


def issue_session_token(user_id, password_hash):
    """Start a session and return the token response for it."""

    session_id = create_session(
        user_id, password_hash, TOKEN_LIFETIME_SECONDS
    )

    if session_id is None:
        raise HTTPException(
            status_code=401,
            detail="Password was changed. Sign in again.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return {
        "access_token": create_access_token(user_id, session_id),
        "token_type": "bearer",
        "expires_in": TOKEN_LIFETIME_SECONDS
    }


def second_factor_accepted(user_id, record, code):
    """Check and use up an app code or a recovery code."""

    code = two_factor.normalize_code(code)

    if two_factor.is_app_code(code):
        secret = two_factor.decrypt_secret(user_id, record)
        step = two_factor.matching_step(secret, code)
        return step is not None and use_step(user_id, step)

    return use_recovery_code(
        user_id,
        two_factor.hash_recovery_code(user_id, code, record["recovery_key_id"])
    )


def verify_credentials(
    credentials: LoginRequest,
    http_request: Request,
    check_second_factor=True
):
    """Check one throttled login attempt and return the user.

    Earlier failures are cleared only when every step succeeds. Clearing
    them after the password alone would allow unlimited code guesses.
    """

    client = http_request.client.host if http_request.client else "unknown"
    wait_seconds = login_limiter.reserve(client, credentials.username)

    if wait_seconds:
        raise HTTPException(
            status_code=429,
            detail="Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(wait_seconds)}
        )

    user = authenticate_user(
        credentials.username,
        credentials.password
    )

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if user.get("disabled"):
        # Only someone who knows the password learns this.
        login_limiter.release(client, credentials.username)
        raise HTTPException(
            status_code=403,
            detail="This account is disabled. Ask an administrator."
        )

    record = get_two_factor(user["id"]) if check_second_factor else None

    if record is not None and record["enabled"]:
        if not credentials.code:
            login_limiter.release(client, credentials.username)
            raise HTTPException(
                status_code=401,
                detail="Two-factor code required",
                headers={
                    "WWW-Authenticate": "Bearer",
                    "X-Two-Factor": "required"
                }
            )

        try:
            accepted = second_factor_accepted(
                user["id"], record, credentials.code
            )
        except two_factor.TwoFactorUnavailable as error:
            login_limiter.release(client, credentials.username)
            raise HTTPException(status_code=503, detail=str(error)) from None

        if not accepted:
            raise HTTPException(
                status_code=401,
                detail="Invalid or already used two-factor code",
                headers={
                    "WWW-Authenticate": "Bearer",
                    "X-Two-Factor": "required"
                }
            )

    login_limiter.succeeded(client, credentials.username)

    return user


def confirm_identity(
    session, password, http_request, code=None, check_second_factor=False
):
    """Re-check the signed-in user before a sensitive account change."""

    try:
        return verify_credentials(
            LoginRequest(
                username=session["username"], password=password, code=code
            ),
            http_request,
            check_second_factor
        )
    except HTTPException as error:
        if error.status_code != 401:
            raise
        # The session itself is still valid, so this is not a 401.
        detail = (
            error.detail if "X-Two-Factor" in error.headers
            else "Current password is incorrect"
        )
        raise HTTPException(status_code=403, detail=detail) from None


@router.post("/login")
def login(request: LoginRequest, http_request: Request):

    user = verify_credentials(request, http_request)

    return {
        "message": "LOGIN SUCCESSFUL",
        "user_id": user["id"],
        "username": user["username"]
    }


# Reads "Authorization: Bearer <token>"
bearer_scheme = HTTPBearer(auto_error=False)


@router.post("/token")
def issue_token(request: LoginRequest, http_request: Request):
    """Verify credentials and issue a short-lived token."""

    # Do not issue tokens without a configured signing key.
    try:
        get_token_secret()
    except RuntimeError:
        raise HTTPException(
            status_code=503,
            detail="Token service is not configured"
        )

    user = verify_credentials(request, http_request)

    return issue_session_token(user["id"], user["password_hash"])


def get_current_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    )
):
    """Return the user and session behind a valid Bearer token."""

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"}
        )

    try:
        user_id, session_id = decode_access_token(
            credentials.credentials
        )

    except RuntimeError:
        raise HTTPException(
            status_code=503,
            detail="Token service is not configured"
        )

    except (jwt.InvalidTokenError, ValueError, OverflowError):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if not is_session_active(session_id, user_id):
        raise HTTPException(
            status_code=401,
            detail="Session has ended. Sign in again.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    user = get_user_by_id(user_id)

    if user is None or user.get("disabled"):
        raise HTTPException(
            status_code=401,
            detail="User account not found",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return {
        "user_id": user["id"],
        "username": user["username"],
        "role": user.get("role", "user"),
        "session_id": session_id
    }


@router.get("/me")
def get_current_user(session=Depends(get_current_session)):
    """Return the identity from a valid Bearer token."""

    return {
        "message": "PROTECTED ROUTE ACCESS GRANTED",
        "user_id": session["user_id"],
        "username": session["username"],
        "role": session["role"]
    }


@router.post("/renew")
def renew(session=Depends(get_current_session)):
    """Extend a session in use, up to the maximum session age."""

    if not renew_session(
        session["session_id"], session["user_id"],
        TOKEN_LIFETIME_SECONDS, MAX_SESSION_SECONDS
    ):
        raise HTTPException(
            status_code=409, detail="Sign in again to continue"
        )

    return {
        "access_token": create_access_token(
            session["user_id"], session["session_id"]
        ),
        "token_type": "bearer",
        "expires_in": TOKEN_LIFETIME_SECONDS
    }


@router.post("/logout", status_code=204)
def logout(session=Depends(get_current_session)):
    """End this session, so its token stops working immediately."""

    end_session(session["session_id"], session["user_id"])


@router.post("/logout-all", status_code=204)
def logout_everywhere(session=Depends(get_current_session)):
    """End every session of this account, including this one."""

    end_all_sessions(session["user_id"])


@router.post("/password")
def update_password(
    request: PasswordChangeRequest,
    http_request: Request,
    session=Depends(get_current_session)
):
    """Change the password, end all sessions and return a new token."""

    user = confirm_identity(session, request.current_password, http_request)

    try:
        new_hash = change_password(user, request.new_password)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from None

    if new_hash is None:
        raise HTTPException(
            status_code=409, detail="Password was changed by another request"
        )

    return issue_session_token(user["id"], new_hash)


@router.get("/two-factor")
def two_factor_status(session=Depends(get_current_session)):
    record = get_two_factor(session["user_id"])
    enabled = record is not None and record["enabled"] == 1

    return {
        "enabled": enabled,
        "recovery_codes_left": record["recovery_codes_left"] if enabled else 0
    }


@router.post("/two-factor/setup")
def start_two_factor(
    request: PasswordConfirmation,
    http_request: Request,
    session=Depends(get_current_session)
):
    """Create a secret. Sign-in is unaffected until a code confirms it."""

    confirm_identity(session, request.password, http_request)
    user_id = session["user_id"]
    secret = two_factor.generate_secret()

    try:
        sealed = two_factor.encrypt_secret(user_id, secret)
    except two_factor.TwoFactorUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from None

    if not save_pending_secret(user_id, *sealed):
        raise HTTPException(
            status_code=409, detail="Two-factor sign-in is already enabled"
        )

    return two_factor.enrollment_details(session["username"], secret)


@router.post("/two-factor/enable")
def finish_two_factor(
    request: TwoFactorCode,
    session=Depends(get_current_session)
):
    """Confirm the app works, then return the recovery codes once."""

    user_id = session["user_id"]
    record = get_two_factor(user_id)

    if record is None or record["enabled"]:
        raise HTTPException(
            status_code=409, detail="Start two-factor setup first"
        )

    try:
        step = two_factor.matching_step(
            two_factor.decrypt_secret(user_id, record),
            two_factor.normalize_code(request.code)
        )
        codes = two_factor.generate_recovery_codes()
        hashes = [
            two_factor.hash_recovery_code(user_id, code, record["key_id"])
            for code in codes
        ]
    except two_factor.TwoFactorUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from None

    if step is None:
        raise HTTPException(
            status_code=422,
            detail="That code is not valid. Check the clock on your phone."
        )

    if not enable_two_factor(
        user_id, record["nonce"], step, hashes, session["session_id"]
    ):
        raise HTTPException(
            status_code=409, detail="Setup was restarted. Scan the new code."
        )

    return {"enabled": True, "recovery_codes": codes}


@router.post("/two-factor/disable")
def disable_two_factor(
    request: PasswordConfirmation,
    http_request: Request,
    session=Depends(get_current_session)
):
    """Turn two-factor off after checking the password and a code."""

    confirm_identity(
        session, request.password, http_request,
        code=request.code, check_second_factor=True
    )
    remove_two_factor(session["user_id"])

    return {"enabled": False}
