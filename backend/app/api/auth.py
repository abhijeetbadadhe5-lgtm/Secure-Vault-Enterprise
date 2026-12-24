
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
    is_session_active
)
from backend.app.security.login_limiter import LoginLimiter


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


login_limiter = LoginLimiter()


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


def verify_credentials(credentials: LoginRequest, http_request: Request):
    """Check one throttled login attempt and return the user."""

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

    login_limiter.succeeded(client, credentials.username)

    return user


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

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="User account not found",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return {
        "user_id": user["id"],
        "username": user["username"],
        "session_id": session_id
    }


@router.get("/me")
def get_current_user(session=Depends(get_current_session)):
    """Return the identity from a valid Bearer token."""

    return {
        "message": "PROTECTED ROUTE ACCESS GRANTED",
        "user_id": session["user_id"],
        "username": session["username"]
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

    try:
        user = verify_credentials(
            LoginRequest(
                username=session["username"],
                password=request.current_password
            ),
            http_request
        )
    except HTTPException as error:
        if error.status_code != 401:
            raise
        # The session itself is still valid, so this is not a 401.
        raise HTTPException(
            status_code=403, detail="Current password is incorrect"
        ) from None

    try:
        new_hash = change_password(user, request.new_password)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from None

    if new_hash is None:
        raise HTTPException(
            status_code=409, detail="Password was changed by another request"
        )

    return issue_session_token(user["id"], new_hash)
