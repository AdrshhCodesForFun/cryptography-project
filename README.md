# AuthGuard

AuthGuard is a Cryptography and Network Security PBL about salted password verification, repeated-login controls, access control, and security monitoring. Python and Flask serve a responsive dashboard backed by SQLite. The original PBKDF2-HMAC-SHA256 design remains central.

## Windows and VS Code setup

Install Python 3.10 or later, open this folder in VS Code, and select `.venv\Scripts\python.exe` with **Python: Select Interpreter** after creating the environment. Run these commands in the integrated PowerShell terminal. Activation is optional.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:AUTHGUARD_SECRET_KEY = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))")
.\.venv\Scripts\python.exe -m flask --app app init-admin
.\.venv\Scripts\python.exe app.py
```

Open [AuthGuard on localhost](http://127.0.0.1:8000/). Use **Administrator sign-in** with the account created interactively. Public registration always creates a standard user. The development server binds to loopback. `python server.py` remains a compatible launcher and `python main.py` runs the optional CLI against the same database.

Use the same protected environment secret across restarts if sessions should survive restarts. Without a configured key the app generates a process-local key for a one-process classroom run. `.env.example` lists settings to load into your environment. Before broader deployment, configure HTTPS, trusted hostnames, production serving and filesystem permissions. Set `AUTHGUARD_HTTPS=1` only when serving over HTTPS.

Registration accepts passwords of 8 to 256 characters. The strength meter rates 8 to 11 characters as Weak. Varied passwords can reach Medium at 12 characters and Strong at 16. Recognized common and repeated patterns stay Weak.

## Lockout policies

Permanent lockout is the default. An administrator can unlock a locked account or clear a nonzero failure counter. For a 10-minute lockout, set the following before launching either interface.

```powershell
$env:AUTHGUARD_LOCKOUT_POLICY = "temporary"
$env:AUTHGUARD_LOCKOUT_SECONDS = "600"
```

The policy applies when a new lock is created. Existing locks retain their stored expiry or permanent status. After three consecutive incorrect passwords, the account rejects all sign-in attempts, and existing sessions are revoked. Temporary locks are cleared on the next authentication or administrator refresh after expiry. Limits of six requests per username and 30 per source IP per fixed minute also apply. An automatic lockout may be abused to deny access to a legitimate user.

## Import legacy users

Run from the project directory with the intended database configuration active.

```powershell
.\.venv\Scripts\python.exe migrate_users.py users.json
```

The import validates the source and writes a timestamped copy beside it before inserting records. It preserves hashes, salts, counters, and lock status without asking for passwords. It keeps stored expiries and treats locked records without an expiry as permanent. Existing usernames are skipped. Original names and creation dates were unavailable, so usernames become display names and records receive the import time. Legacy audit history stays in the original local file. Users with older passwords can still sign in if their credentials are otherwise valid.

## Classroom demonstration

Set `$env:AUTHGUARD_DEMO = "1"` before launching. This selects `instance/authguard-demo.db`. Initialize an administrator in this mode. Optionally run `.\.venv\Scripts\python.exe -m flask --app app seed-demo` to create synthetic accounts and actual audit activity, including a locked account. The seed command asks for a demo password interactively. See the [presentation guide](docs/PRESENTATION_GUIDE.md) for the live workflow.

## Tests and project documents

```powershell
.\.venv\Scripts\python.exe -m pytest -q
python -B -m unittest discover -s tests -v
```

The suite supports either runner and uses temporary SQLite databases.

- [Project report](docs/PROJECT_REPORT.md) covers scope, design and comparison.
- [Architecture](docs/ARCHITECTURE.md) contains the implementation diagrams.
- [Member 2 viva guide](docs/MEMBER_2_EXPLANATION.md) explains authentication and access control.
- [Security analysis](docs/SECURITY_ANALYSIS.md) documents protections, trade-offs and deployment limits.
- [Test report](docs/TEST_REPORT.md) records executed checks.
- [Presentation guide](docs/PRESENTATION_GUIDE.md) gives the classroom demo sequence.

Team roles cover cryptography and registration, authentication and access control, and integration and documentation. ChatGPT assisted with implementation, review, and test design.
