import os

from fastapi import FastAPI, Depends
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.app.api.validation import install_error_handlers





from backend.app.security.encrypted_upload_key_file_guard import (
    activate_encrypted_upload_with_key_file_guard
)


from backend.app.api.health import (
    router as health_router
)

from backend.app.api.documents import (
    router as documents_router
)

from backend.app.api.document_metadata import (
    router as metadata_router
)

from backend.app.api.auth import (
    router as auth_router
)

from backend.app.api.private_documents import (
    router as private_documents_router
)

from backend.app.security.legacy_routes import (
    reject_legacy_document_access
)


app = FastAPI(
    title="SecureVault Enterprise API",
    version="0.8.0"
)

install_error_handlers(app)

# Reject other host names, so a website cannot reach this local
# server through DNS rebinding.
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=os.environ.get(
        "SECUREVAULT_ALLOWED_HOSTS", "127.0.0.1,localhost"
    ).split(",")
)


# Health endpoint
app.include_router(health_router)


# OLD DOCUMENT APIS — RETIRED
# The dependency rejects every request with HTTP 410.
# The routes are also hidden from Swagger.
app.include_router(
    documents_router,
    dependencies=[Depends(reject_legacy_document_access)],
    include_in_schema=False
)

app.include_router(
    metadata_router,
    dependencies=[Depends(reject_legacy_document_access)],
    include_in_schema=False
)


# Authentication routes
app.include_router(auth_router)


# NEW JWT-PROTECTED DOCUMENT ROUTES
app.include_router(private_documents_router)

# Fast-track: public UI shell only. All document APIs still require JWT.
from backend.app.api.vault_ui import router as vault_ui_router
app.include_router(vault_ui_router)

# LESSON 69:
# Encrypted uploads are disabled by default.
#
# Explicit activation requires:
# SECUREVAULT_ENABLE_ENCRYPTED_UPLOAD=1
#
# Registration validates trusted database,
# storage and DPAPI key configuration.
#
# Do not suppress configuration exceptions.


encrypted_upload_activation = (
    activate_encrypted_upload_with_key_file_guard(
        app=app,
        environment=os.environ
    )
)






# FAST-TRACK: Attach download only after all existing enabled-mode guards
# have validated the deployment and registered the encrypted upload route.
# Keep SECUREVAULT_ENABLE_ENCRYPTED_UPLOAD unset/0 until deployment review.
if encrypted_upload_activation.get("registered") is True:
    from backend.app.security.encrypted_upload_registration import (
        check_encrypted_upload_configuration,
    )
    from backend.app.security.encrypted_download_router import (
        create_jwt_encrypted_download_router,
    )

    _encrypted_config = check_encrypted_upload_configuration(os.environ)
    app.include_router(
        create_jwt_encrypted_download_router(
            db_path=_encrypted_config["db_path"],
            storage_dir=_encrypted_config["storage_dir"],
            key_directory=_encrypted_config["key_directory"],
        )
    )


@app.get("/")
def home():
    return {
        "message": "Welcome to SecureVault Enterprise API"
    }


# SECUREVAULT BATCH 2 - DEMO ONLY
from backend.app.api.vault_organizer import router as vault_organizer_router, observe_actions as vault_observe_actions
app.include_router(vault_organizer_router)
vault_observe_actions(app)

from backend.app.api.vault_admin import router as vault_admin_router
from backend.app.api.vault_trash import router as vault_trash_router
from backend.app.api.vault_sharing import router as vault_sharing_router
app.include_router(vault_admin_router)
app.include_router(vault_trash_router)
app.include_router(vault_sharing_router)


# SECUREVAULT BATCH 3 (ISOLATED DEMO)
# Register the new binary routes only after existing Windows ACL / SID / KEK guards pass.
if encrypted_upload_activation.get('registered') is True:
    from backend.app.api.vault_binary import API as vault_binary_router
    app.include_router(vault_binary_router)
