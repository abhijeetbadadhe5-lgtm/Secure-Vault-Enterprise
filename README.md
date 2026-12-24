<div align="center">

<h1 align="center"><img src="docs/assets/securevault-logo.png" width="68" alt="SecureVault shield logo" />&nbsp; SecureVault Enterprise</h1>

### A Windows-first document vault with authenticated APIs and guarded encrypted storage.

[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla-F7DF1E?logo=javascript&logoColor=222)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![Windows](https://img.shields.io/badge/Windows-First-0078D4?logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![Cryptography](https://img.shields.io/badge/Cryptography-AES--GCM-6C43A3?logo=letsencrypt&logoColor=white)](https://cryptography.io/)
[![JWT](https://img.shields.io/badge/Auth-JWT-000000?logo=jsonwebtokens&logoColor=white)](https://jwt.io/)
[![Tests](https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise/actions/workflows/tests.yml)
[![Status](https://img.shields.io/badge/Status-Development-orange)](#tests-and-current-project-status)

**[Repository](https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise) · [Features](#feature-tour) · [Architecture](#architecture) · [Setup](#run-locally) · [How to use](#how-to-use-securevault) · [Security](#security-model) · [Screenshots](#screenshots)**

<img src="https://img.shields.io/badge/BUILT_WITH-Python_%7C_FastAPI_%7C_Cryptography-202A44?style=for-the-badge" alt="Built with Python, FastAPI and cryptography" />

</div>

![SecureVault dashboard](docs/screenshots/03-dashboard.jpg)

---

## Overview

SecureVault Enterprise is a local-first document-management project built around a Python/FastAPI backend, a browser-based dashboard, and security controls for authentication, document ownership, file integrity, and encrypted storage.

The project explores how a document vault can combine short-lived access tokens, authenticated encryption, protected key material, and owner-scoped API operations. Encrypted upload and download routes are **guarded**: they stay disabled until `setup_vault` has configured them, and are registered only after server-side preflight checks pass.

> **Project status:** Development / local MVP. This repository is not presented as a production-audited service. Review the configuration and limitations below before enabling encrypted storage or using real documents.

## Why this project?

Sensitive documents need more than a file upload button. A document vault must authenticate users, enforce ownership, protect encryption keys, detect tampering, and fail safely when its storage prerequisites are missing.

SecureVault Enterprise is a hands-on implementation project exploring those responsibilities together. It brings together backend API design, browser UI development, authentication, cryptographic building blocks, Windows-specific key protection, and database-backed document metadata.

### At a glance

| Focus | What the project demonstrates |
|---|---|
| 🔐 Identity | Password verification and short-lived JWT access tokens |
| 🛡️ Access control | Authenticated, owner-scoped document operations |
| 🔒 Confidentiality | AES-256-GCM encryption modules and key-wrapping logic |
| 🧩 Key protection | Windows DPAPI-backed KEK storage |
| 🧪 Integrity | Keyed SHA-256 fingerprints and authenticated-encryption checks |
| 🗂️ Usability | Browser dashboard, document organization, search and filters |
| ⚙️ Engineering | FastAPI routes, SQLite repositories, migrations and focused tests |

### Contents

- [Feature tour](#feature-tour)
- [Security model](#security-model)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Repository structure](#repository-structure)
- [Run locally](#run-locally)
- [How to use SecureVault](#how-to-use-securevault)
- [Encrypted-storage configuration](#encrypted-storage-configuration)
- [API overview](#api-overview)
- [Tests and project status](#tests-and-current-project-status)
- [Screenshots](#screenshots)
- [Roadmap](#roadmap)

## Feature tour

| Capability | Description | Implementation note |
|---|---|---|
| 🖥️ Vault dashboard | Browser-based interface for navigating document metadata | Served at `/vault` |
| 👤 Authentication | Credential verification and JWT issuance | Argon2id hashes; 15-minute tokens; failed sign-ins are limited |
| 🧭 Authorization | User identity resolution and document ownership checks | Protected API routes |
| 📁 Organization | Folder, tag, favorite, search and sorting workflows | Metadata-oriented operations |
| 🔐 Authenticated encryption | AES-256-GCM file encryption primitives | Encryption and authentication are combined |
| 🗝️ Key hierarchy | Data-key wrapping and protected KEK storage | Windows DPAPI-backed key store |
| 🧾 Integrity checks | Keyed SHA-256 content fingerprints and validation helpers | Hashing is separate from encryption |
| 📄 File validation | Structural checks, then a scan by the host's antivirus | Uses Windows AMSI; needs an active antivirus |
| 📲 Two-factor sign-in | Authenticator-app codes and one-time recovery codes | Optional for each account |
| 🤝 Sharing | Read-only access for another account until a deadline | 1 hour to 30 days |
| 🗑️ Trash | Restore deleted files or remove them permanently | Files stay encrypted in the trash |
| 👥 Administration | Create, disable and promote accounts | Administrators cannot open other users' files |
| 📜 Activity history | HMAC-chained event records | Edits and removals can be detected |
| 💾 Key backup and rotation | Passphrase-protected key export and key replacement | Command-line tools |
| 🚦 Safe activation | Preflight checks before encrypted routes are registered | Disabled until setup has run |

> **Important distinction:** files are encrypted by the server before they are stored. This is not end-to-end encryption: the server handles the plaintext during upload and download.

| Area | Implementation |
|---|---|
| Web dashboard | Browser UI served at `/vault`, with document metadata, search, sorting, folders, tags, favorites, and activity views |
| Authentication | Username/password verification, Argon2id password hashing, and short-lived JWT Bearer tokens |
| Authorization | Protected document routes resolve the authenticated identity and use owner-scoped database queries |
| File encryption | AES-256-GCM encryption modules with authenticated associated data |
| Key protection | Windows DPAPI protects a Key Encryption Key (KEK) for the current Windows user; key-wrapping code protects document keys |
| Integrity metadata | Keyed SHA-256 fingerprints for document content and upload validation |
| Data layer | SQLite repositories and migration modules for user and document metadata |
| Upload safeguards | Filename, file-type, content, and size checks; encrypted upload activation includes configuration and key-recovery preflight |
| Binary-file module | Guarded PDF, DOCX, XLSX, PNG, and JPEG handling with structural checks and a 5 MiB limit |

### Security design highlights

- **Argon2id password hashing:** passwords are verified against stored hashes rather than stored as plaintext.
- **JWT Bearer authentication:** tokens use HS256, include an issuer and expiry, and last 15 minutes. The dashboard renews a session in use, up to 8 hours after sign-in.
- **AES-256-GCM:** authenticated encryption detects changes to ciphertext, authentication tags, keys, or associated context.
- **Owner-bound context:** encryption metadata can bind content to a document owner and filename or storage identifier.
- **Windows DPAPI:** a 256-bit KEK is protected for the current Windows user. A protected key file is not a portable substitute for a secure key backup.
- **Keyed fingerprints:** the database stores HMAC-SHA-256 values, so a copied database cannot be used to test guesses about file content.
- **Login protection:** 5 failed attempts per account and 20 per client in 15 minutes; new passwords need at least 12 characters. Counters are in memory and reset on restart.
- **Two-factor sign-in:** optional authenticator-app codes, each accepted once. Secrets are encrypted with a key derived from the protected KEK. Ten one-time recovery codes are stored only as keyed hashes.
- **Roles:** the first account is the administrator. Administrators create, disable and promote accounts, and must confirm with their password. They cannot open other users' files.
- **Sharing:** a user can share a file read-only with one other account for 1 hour to 30 days. The owner sees when it is opened. Moving the file to the trash ends its shares.
- **Tamper-evident history:** activity records form an HMAC chain, so editing or removing them in the database is detected. It cannot detect changes by someone who also has the `.env` key, or a whole database restored from an older copy.
- **Server-side sessions:** each token belongs to a session that ends on sign-out. Changing the password ends all other sessions.
- **Browser protections:** the dashboard keeps its access token in tab memory and UI responses set controls such as `Cache-Control: no-store`, `X-Content-Type-Options`, and a Content Security Policy.

## Security model

SecureVault is organized around several security boundaries. Each one addresses a different risk; no single control replaces the others.

| Layer | Control | Security purpose |
|---|---|---|
| Credential storage | Argon2id password hashing | Makes offline password guessing more expensive than storing plaintext or a fast hash |
| API authentication | Signed, expiring JWT Bearer tokens | Establishes the caller identity on protected requests |
| Authorization | Owner-scoped repository queries | Prevents a user from accessing another user's document records through normal API paths |
| File confidentiality | AES-256-GCM | Encrypts content and authenticates ciphertext |
| Key protection | Key wrapping + Windows DPAPI | Separates document encryption keys from the protected KEK |
| Integrity | Keyed SHA-256 and GCM authentication | Detects content changes; GCM also authenticates encrypted payloads |
| Upload activation | Configuration and recovery preflight | Keeps encrypted routes unavailable if required storage/key prerequisites are absent |
| Browser response handling | No-store and related response headers | Reduces caching and common browser-side exposure |

### Simplified key hierarchy

~~~mermaid
flowchart TB
    A[Windows user context] --> B[DPAPI-protected KEK]
    B --> C[Wrap / unwrap document key]
    C --> D[Document Encryption Key]
    D --> E[AES-256-GCM]
    E --> F[Encrypted document]
    G[Keyed SHA-256 fingerprint] -. integrity metadata .-> F
~~~

**Security boundaries and limitations**

- DPAPI protection is tied to the Windows user and machine context. Plan and test key recovery before moving data to another machine or account.
- JWT signing secrets must be generated and stored outside source control.
- SHA-256 alone does not authenticate a file. Use authenticated encryption or a trusted signature when authenticity is required.
- Malware scanning relies on the antivirus active on the host. Without one, uploads are accepted unscanned and the dashboard shows a warning. No scanner catches everything.
- The project has not undergone an independent penetration test or formal cryptographic review.

## Architecture

The high-level authenticated document flow is:

~~~mermaid
flowchart TD
    A[Browser dashboard] --> B[POST /auth/token]
    B --> C[Verify password hash]
    C --> D[Issue short-lived JWT]
    D --> E[Protected API request with Bearer token]
    E --> F[Verify token and resolve user]
    F --> G[Check document ownership]
    G --> H[(SQLite metadata)]
    G --> I{Encrypted routes enabled?}
    I -- No --> J[Encrypted storage remains unavailable]
    I -- Yes, after preflight --> K[AES-256-GCM file encryption]
    K --> L[Wrap document key with protected KEK]
    L --> M[Ciphertext storage]
    M --> N[Owner-checked download and authenticated decryption]
~~~

This diagram describes the guarded encrypted-storage path. Encrypted routes are not available until setup has run.

### Request lifecycle

1. The browser submits credentials to the token endpoint.
2. The API verifies the stored password hash and issues a short-lived JWT.
3. The browser sends the token as a Bearer token on protected requests.
4. The API validates the token and resolves the authenticated user.
5. The repository operation is scoped to that user.
6. If an encrypted route is requested, it is available only when its guarded registration checks have passed.
7. On a valid encrypted-storage path, the document key is used for AES-GCM and key material is protected through the configured key hierarchy.

## Technology stack

- **Backend:** Python 3.12+, FastAPI, Pydantic
- **Authentication:** PyJWT, Argon2
- **Cryptography:** `cryptography` (AES-GCM), SHA-256, Windows DPAPI via `pywin32`
- **Database:** SQLite
- **Frontend:** HTML, CSS, vanilla JavaScript
- **API style:** REST with JSON and Bearer-token authentication
- **Development platform:** Windows 10/11

## Repository structure

~~~text
Secure-Vault-Enterprise/
├── backend/
│   ├── api_main.py                 # FastAPI application entry point
│   ├── setup_vault.py              # First-time setup and new accounts
│   ├── run.py                      # Start the app
│   ├── key_backup.py               # Export, restore and check keys
│   ├── rotate_key.py               # Replace the encryption key
│   ├── reset_password.py           # Reset a forgotten password
│   ├── verify_history.py           # Check the activity history
│   ├── app/
│   │   ├── api/                    # Authentication, documents, vault UI and APIs
│   │   ├── core/                   # Core application configuration
│   │   ├── database/               # SQLite access, repositories and migrations
│   │   ├── security/               # JWT, password, encryption and key protection
│   │   └── services/               # Document services
│   └── tests/                      # Unit and end-to-end tests
├── frontend/
│   ├── index.html                  # Vault dashboard
│   ├── vault.css                   # Dashboard styling
│   └── vault.js                    # Dashboard interactions and API calls
├── docs/                           # Images for this README
├── requirements.txt                # Pinned dependencies
└── README.md
~~~

## Run locally

You need Windows 10 or 11, Git, and Python 3.12 or later. Windows is required because the encryption key is protected with DPAPI.

~~~powershell
git clone https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise.git
cd Secure-Vault-Enterprise
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m backend.setup_vault --username yourname
.\.venv\Scripts\python.exe -m backend.run
~~~

`setup_vault` asks for a password, then creates the databases, private storage folders, the DPAPI-protected key, a local `.env` file and your account. It never replaces existing data or keys. Run it again with a different `--username` to add another account.

If Git reports `Filename too long`, clone into a shorter folder path.

Open these local addresses:

- Dashboard: http://127.0.0.1:8766/vault
- Health check: http://127.0.0.1:8766/health
- Interactive API documentation: http://127.0.0.1:8766/docs

## How to use SecureVault

1. **Start the app.** In the project folder, run `.\.venv\Scripts\python.exe -m backend.run` and leave that window open. Press `Ctrl+C` in it to stop.
2. **Sign in** at http://127.0.0.1:8766/vault. The first account created is the administrator.
3. **Add files.** Use *Upload files* for `.txt` (up to 1 MiB), or *Binary files* for PDF, DOCX, XLSX, PNG and JPEG (up to 5 MiB). File names may contain letters, digits, dots, hyphens and underscores, but no spaces.
4. **Organize.** Give text documents a folder, tags or a star, then search and sort in *My documents*.
5. **Download** a file to get the decrypted original.
6. **Share** a file with another account for 1 to 720 hours. The other person finds it under *Sharing*. You can stop at any time.
7. **Delete** moves a file to the *Trash*, where you can restore it or delete it forever.
8. **Turn on two-factor sign-in** under *Account*: scan the QR code, enter the code from your app, and save the recovery codes.
9. **Add people** under *Administration*.
10. **Back up** your keys and files before storing anything important. See [Back up and restore](#back-up-and-restore).

An unused session ends after 15 minutes. A session in use lasts up to 8 hours.

### Forgotten password

On the computer that hosts the vault, run:

~~~powershell
.\.venv\Scripts\python.exe -m backend.reset_password --username yourname
~~~

This sets a new password and signs the account out everywhere. Its files stay readable. Two-factor sign-in stays on; add `--remove-two-factor` if the authenticator app and recovery codes are lost too. Anyone who can run commands as the vault's Windows account can do this, so protect that account.

### Replace the encryption key

Stop the app, then run:

~~~powershell
.\.venv\Scripts\python.exe -m backend.rotate_key
~~~

Every file key is wrapped again with a new key, and the command then checks that each file opens. Make a new key backup afterwards. Old key files are kept, because earlier backups and unused recovery codes still need them.

### Check the activity history

~~~powershell
.\.venv\Scripts\python.exe -m backend.verify_history
~~~

### Update an existing vault

Back up the vault, update the code, install `requirements.txt` again and start the app. Databases are upgraded on start. The oldest account becomes the administrator.

## Encrypted-storage configuration

`setup_vault` writes these settings to `.env`. Without them, encrypted routes stay disabled.

| Setting | Purpose |
|---|---|
| `SECUREVAULT_JWT_SECRET` | Signs access tokens |
| `SECUREVAULT_FINGERPRINT_KEY` | Keys the content fingerprints stored in the database |
| `SECUREVAULT_ENABLE_ENCRYPTED_UPLOAD` | `1` enables encrypted routes after all checks pass; `0` disables them |
| `SECUREVAULT_UPLOAD_DB_PATH` | Existing document database |
| `SECUREVAULT_UPLOAD_STORAGE_DIR` | Encrypted text files |
| `SECUREVAULT_UPLOAD_KEK_DIR` | DPAPI-protected key files; must be separate from storage |
| `SECUREVAULT_UPLOAD_KEK_ID` | Key identifier |
| `SECUREVAULT_UPLOAD_WINDOWS_SID` | The only Windows account allowed to run encrypted storage |
| `SECUREVAULT_BINARY_STORAGE_DIR` | Encrypted PDF, Office and image files |
| `SECUREVAULT_ALLOWED_HOSTS` | Optional; host names the server accepts, default `127.0.0.1,localhost` |

At startup the app checks the paths, folder permissions, Windows account, database and key. If any check fails, it refuses to start.

### Back up and restore

The key opens only for the Windows account and computer that created it, so copying the key file is not a usable backup. Export a passphrase-protected copy to another drive instead:

~~~powershell
.\.venv\Scripts\python.exe -m backend.key_backup export D:\vault-keys.svbackup
~~~

That file contains keys only. With the app stopped, also copy `backend/data`, `runtime/encrypted-files` and `runtime/binary-files`, and repeat that copy regularly. Store the passphrase apart from the backup: without it the keys cannot be restored, and anyone holding the passphrase, the backup and the files can decrypt them.

To recover on a new account or computer:

1. Clone the project and install `requirements.txt`. **Do not run `setup_vault`.**
2. Copy the three folders back into the same places. Do not copy `.env`.
3. Restore the keys, then start the app and sign in with your existing account:

~~~powershell
.\.venv\Scripts\python.exe -m backend.key_backup restore D:\vault-keys.svbackup
~~~

Restore decrypts every file and reports any that do not open. Run `python -m backend.key_backup check` at any time to repeat that test.

Uploads get structural checks and are then scanned in memory through Windows AMSI by the antivirus on the host. If no antivirus is active, uploads are **accepted without a scan** and the dashboard says so.

## API overview

| Method | Endpoint | Purpose | Access |
|---|---|---|---|
| GET | `/health` | Application health response | Public |
| POST | `/auth/token` | Verify credentials and issue a JWT | Credentials required |
| GET | `/auth/me` | Return the authenticated account identity | Bearer token |
| POST | `/auth/password` | Change password, end all sessions and return a new token | Bearer token and current password |
| GET | `/auth/two-factor` | Two-factor status and recovery codes left | Bearer token |
| POST | `/auth/two-factor/setup`, `/enable`, `/disable` | Turn two-factor sign-in on or off | Bearer token, plus password or code |
| POST | `/auth/renew` | Extend a session in use, at most 8 hours after sign-in | Bearer token |
| GET / POST / DELETE | `/vault/trash` | List, restore or permanently delete trashed files | Bearer token |
| GET / POST / DELETE | `/vault/shares` | Share files read-only until a deadline | Bearer token |
| GET / POST / PATCH | `/admin/users` | Manage accounts | Administrator |
| GET | `/admin/history-check` | Verify the activity history | Administrator |
| POST | `/auth/logout` | End the current session | Bearer token |
| POST | `/auth/logout-all` | End every session of the account | Bearer token |
| GET / POST | `/documents/private` | List owned document metadata / create a metadata record | Bearer token |
| GET / PATCH / DELETE | `/documents/private/{document_id}` | Read, rename, or move an owned document to the trash | Bearer token |
| POST | `/documents/private/upload/check` | Validate a text upload without storing it | Bearer token |
| GET | `/vault` | Serve the browser dashboard | Public UI shell |
| GET | `/vault/status` | Report whether guarded encrypted upload was registered | Public capability flag |
| GET / PUT | `/vault/organize/...` | Read or update folder, tag, favorite, and activity metadata | Bearer token |
| POST / GET | `/documents/{document_id}/encrypted-content` | Encrypted upload / download | Only when guarded registration succeeds |
| POST / GET | `/vault/binary/...` | Optional encrypted binary-document operations | Conditional; requires its prerequisites |

For exact request and response schemas, run the app locally and open `/docs`.

## Tests and current project status

~~~powershell
.\.venv\Scripts\python.exe -m unittest discover -s backend/tests
~~~

The suite includes an end-to-end test that sets up a disposable copy, starts the server, and checks uploads, downloads and user isolation over HTTP. GitHub Actions runs it on Windows for every push and pull request, along with a dependency vulnerability check.

This is a local development project. It makes no production-readiness, compliance or independent security-audit claim. The older recovery-assessment and signed-report modules in `backend/app/security` are not connected to the app yet.

## Roadmap

- [x] Portable, passphrase-protected key backup with a tested restore procedure
- [x] Key rotation
- [x] Change password, sign-out on the server and sign-out everywhere
- [x] Local reset command for a forgotten account password
- [x] Two-factor sign-in with an authenticator app and recovery codes
- [x] Administrator and user roles
- [x] Trash with restore
- [x] Secure sharing with expiry
- [x] Malware scanning and a tamper-evident activity history
- [ ] Version history
- [ ] Independent security review before any production deployment

## Screenshots

Captured from the running app with fictional accounts and sample files.

### Dashboard overview

Document counts, listed file size and storage status.

![SecureVault: Dashboard overview](docs/screenshots/03-dashboard.jpg)

### Document library

Folders, tags, favorites, search and sorting, with an action row for each file.

![SecureVault: Document library](docs/screenshots/04-document-library.jpg)

### Encrypted text upload

Drag and drop or select a `.txt` file. It is scanned, encrypted and stored.

![SecureVault: Encrypted text upload](docs/screenshots/05-encrypted-upload.jpg)

### PDF, Office and image files

The separate area for PDF, DOCX, XLSX, PNG and JPEG files.

![SecureVault: PDF, Office and image files](docs/screenshots/06-binary-files.jpg)

### Sharing

Read-only shares between accounts. Each one ends at its own deadline.

![SecureVault: Sharing](docs/screenshots/09-sharing.jpg)

### Trash

Deleted files stay encrypted until they are restored or permanently deleted.

![SecureVault: Trash](docs/screenshots/10-trash.jpg)

### Two-factor sign-in

An account protected with an authenticator app and one-time recovery codes.

![SecureVault: Two-factor sign-in](docs/screenshots/08-two-factor.jpg)

### Administration

Create, promote, disable and enable accounts, and verify the activity history.

![SecureVault: Administration](docs/screenshots/11-administration.jpg)

### Activity history

Recent events for the signed-in account. The history is tamper-evident, but it is not a certified compliance audit.

![SecureVault: Activity history](docs/screenshots/07-activity-security.jpg)

### Dark mode

The same dashboard after switching the theme.

![SecureVault: Dark mode](docs/screenshots/12-dark-mode.jpg)

### Sign-in

Captured without credentials.

![SecureVault: Sign-in](docs/screenshots/01-sign-in.jpg)

### Interactive API documentation

Swagger UI at `/docs`.

![SecureVault: Interactive API documentation](docs/screenshots/02-api-docs.jpg)

**Screenshot safety:** use fictional test accounts and documents. Never include passwords, JWTs, API keys, DPAPI files, private keys, real personal documents, database contents, or sensitive filesystem paths.

## Demo walkthrough checklist

When preparing a portfolio demo, a useful 60–90 second walkthrough is:

1. Open the vault dashboard and explain the main navigation.
2. Show the document library using fictional sample records.
3. Demonstrate search, sorting, tags, folders or favorites.
4. Open the API documentation and identify the authentication and document routes.
5. Explain the token → identity → ownership-check request path.
6. Explain the guarded encrypted-storage design and the checks it must pass before it is enabled.

Do not demonstrate with real personal or customer documents.

## Engineering concepts demonstrated

- REST API design and request validation
- Authentication versus authorization
- Password hashing and token-based sessions
- Authenticated encryption and key hierarchy concepts
- Windows-specific key protection with DPAPI
- SQLite data access, repositories and schema migrations
- Frontend-to-backend integration
- Feature flags, startup preflight checks and fail-closed activation
- Focused automated tests and regression-oriented development

## Security and responsible use

This repository is for learning, demonstration, and local development. It has not been independently security-audited or certified for regulated or production workloads. Do not expose the development server to the public internet. Do not commit `.env` files, signing secrets, private keys, DPAPI-protected key files, SQLite databases, ciphertext, or real customer documents.

Cryptographic primitives do not by themselves make an application production-secure. Production use would require threat modelling, hardened deployment, access-control review, key lifecycle and recovery procedures, logging controls, backups, monitoring, and independent security testing.

## Author

**Abhijeet Badadhe**

- GitHub: [@abhijeetbadadhe5-lgtm](https://github.com/abhijeetbadadhe5-lgtm)
- Project: [SecureVault Enterprise](https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise)

[![GitHub repository](https://img.shields.io/badge/GitHub-View_Repository-181717?logo=github&logoColor=white)](https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise)
[![Explore code](https://img.shields.io/badge/Explore-Source_Code-2563EB?style=flat&logo=github)](https://github.com/abhijeetbadadhe5-lgtm/Secure-Vault-Enterprise/tree/main)

---

<div align="center">

**SecureVault Enterprise** · Built to explore practical application security, encryption, and secure document workflows.

</div>
