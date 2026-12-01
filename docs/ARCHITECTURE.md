# Architecture

## System

```mermaid
flowchart LR
    Browser --> Flask[Flask routes and Jinja]
    CLI --> Auth[Authentication service]
    Flask --> Auth
    Auth --> Crypto[PBKDF2 and digest comparison]
    Flask --> DB[(SQLite)]
    Auth --> DB
    Legacy[Legacy JSON] --> Import[Validated migration and backup]
    Import --> DB
```

## Registration

```mermaid
flowchart TD
    A[Submit registration form] --> C{Valid CSRF token?}
    C -- No --> Reject[Reject request]
    C -- Yes --> V{Valid input and unique username?}
    V -- No --> F[Audit rejection and show validation message]
    V -- Yes --> H[Generate salt and derive verifier]
    H --> S[Insert USER and registration event in transaction]
    S --> L[Redirect to sign-in]
```

## Authentication

```mermaid
flowchart TD
    A[Submit sign-in form] --> CSRF{Valid CSRF token?}
    CSRF -- No --> B[Reject request]
    CSRF -- Yes --> T[Begin immediate SQLite transaction]
    T --> R{Within rate limit?}
    R -- No --> Q[Audit throttle and return retry interval]
    R -- Yes --> L[Expire due locks and fetch account]
    L --> E{Account exists, expected role and active?}
    E -- No --> D[Perform dummy derivation and audit rejection]
    E -- Yes --> V{Derived digest matches?}
    V -- No --> F[Increment counter and audit failure]
    F --> X{Third failure?}
    X -- Yes --> K[Lock account, revoke sessions and audit]
    V -- Yes --> S[Reset attempts, timestamp login and audit]
    S --> C[Commit, create new session token and rotate CSRF]
```

## Lockout states

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> Active: First or second failure, or successful sign-in
    Active --> Locked: Third consecutive failure
    Locked --> Locked: Sign-in attempt rejected
    Locked --> Active: Administrator recovery
    Locked --> Active: Stored expiry reached and observed
```

## Authentication sequence

```mermaid
sequenceDiagram
    participant B as Browser
    participant W as Flask
    participant A as Authentication logic
    participant D as SQLite
    B->>W: POST credentials and CSRF token
    W->>A: Verify credentials
    A->>D: BEGIN IMMEDIATE and load account
    A->>A: Derive and compare digest
    A->>D: Save account changes and audit event
    A-->>W: Structured result
    W->>D: Store digest of new session token on success
    W-->>B: Rotated session cookie and redirect on success
```

## Administrator recovery

```mermaid
sequenceDiagram
    participant O as Administrator
    participant W as Flask
    participant D as SQLite
    O->>W: Confirm and POST recovery with CSRF
    W->>D: Look up active session and ADMIN role
    W->>D: Clear lock and failures and record actor in transaction
    W-->>O: Redirect to account management
```

## Database relationships

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : holds
    USERS o|--o{ AUTH_LOGS : subject
    USERS o|--o{ AUTH_LOGS : performed_by
    USERS {
        int user_id PK
        string username UK
        string salt
        string password_hash
        int hash_iterations
        string role
        int failed_attempts
        int lockout_until
    }
    SESSIONS {
        string token_hash PK
        int user_id FK
        int expires_at
    }
    AUTH_LOGS {
        int log_id PK
        int user_id FK
        int performed_by FK
        int timestamp
        string event_type
    }
    RATE_LIMITS {
        string scope PK
        string subject PK
        int window
        int count
    }
```

Rate-limit rows represent IP addresses or usernames, including unknown users, so they have no user foreign key. An index supports event/time filtering. The log account and actor reference fields are nullable.
