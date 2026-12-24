"""Shared request limits and safe handling of malformed input."""

import re
import unicodedata
from typing import Annotated

from fastapi import HTTPException, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.app.security.upload_validation import WINDOWS_RESERVED_NAMES


SQLITE_MAX_INTEGER = 2**63 - 1

RecordId = Annotated[int, Path(ge=1, le=SQLITE_MAX_INTEGER)]

UNSAFE_FILENAME_CHARACTERS = re.compile(r'[\\/:*?"<>|]')


def require_safe_filename(filename):
    """Reject names that are paths, invisible or unusable on Windows."""

    unsafe = (
        filename != filename.strip()
        or not filename
        or filename.endswith(".")
        or ".." in filename
        or UNSAFE_FILENAME_CHARACTERS.search(filename)
        or any(unicodedata.category(c) in ("Cc", "Cf", "Cs")
               for c in filename)
        or filename.split(".", 1)[0].upper() in WINDOWS_RESERVED_NAMES
    )

    if unsafe:
        raise HTTPException(
            422, "Filename contains unsupported characters or a reserved name"
        )

    return filename


async def _validation_error(request: Request, error: RequestValidationError):
    # Leave out the submitted values: they can include passwords or
    # document text, and may not be encodable.
    return JSONResponse(
        {
            "detail": [
                {"type": e["type"], "loc": list(e["loc"]), "msg": e["msg"]}
                for e in error.errors()
            ]
        },
        status_code=422
    )


async def _unencodable_text(request: Request, error: UnicodeEncodeError):
    return JSONResponse(
        {"detail": "Request contains invalid Unicode text"}, status_code=422
    )


def install_error_handlers(app):
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(UnicodeEncodeError, _unencodable_text)
