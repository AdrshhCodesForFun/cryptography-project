# Member 2 authentication and access control

## Files and functions

| File | Function | Purpose |
| --- | --- | --- |
| authentication.py | `login_user` | Validate bounds, throttle requests, clear due locks, verify the digest, apply account transitions, and record events atomically. |
| authentication.py | `rate_limit` | Check fixed one-minute counters by IP and case-folded username. Return the remaining seconds when a bucket is exhausted. |
| authentication.py | `expire_lockouts` | Clear due timed locks and audit each expiry. A permanent lock has a null expiry. |
| authentication.py | `recover_account` | Clear the lock and failure counter in a write transaction. Record administrative recovery using the caller's verified account ID. |
| authentication.py | `audit` | Insert an event with UTC epoch time and optional subject, actor, and IP. |
| authentication.py | `register_user` | Validate and initialize an account. Public callers cannot supply an administrative role. |
| security.py | `verify_password` | Derive a candidate using the saved salt and iteration count, then compare digest strings with `hmac.compare_digest`. |
| database.py | `connect` | Open a connection, enable foreign keys, optionally reserve a write transaction, and commit or roll back. |
| app.py | `request_security` | Resolve the cookie token against the live database session, reject expired or locked sessions, and enforce request CSRF. |
| app.py | `sign_in` | Call the service, issue a new opaque token on success, rotate CSRF, and route by login portal. |
| app.py | `protected` | Require a live session and, where configured, the ADMIN role. Audit denied access. |
| app.py | `logout` | Delete the server-side token digest, audit sign-out, and clear the cookie session. |
| app.py | `recover` | Receive a CSRF-protected recovery request under the administrator role check. |
| app.py | `dashboard_api`, `accounts`, `audit_logs`, `audit_csv` | Apply server-side authorization to monitoring and account records. |
| migrate_users.py | `migrate` | Import password verifiers and existing account state with an original-file backup. |
| tests/test_authguard.py | `IntegrationTests` | Assert login, concurrency, expiry, authorization, sessions, and audit behavior. |

## Workflows and dry runs

The sign-in view validates CSRF, then passes credentials to the service. SQLite reserves the writer before the service reads account state. Rate checks run first. The service uses a dummy derivation for an unknown user, wrong portal, or locked account. A matching digest clears failures, records last login, and writes a login event. The route then generates a random token, saves its SHA-256 digest with a 30-minute expiry, and replaces the previous cookie state. Every protected route resolves the token and role from the database. Sign-out revokes the server-side record.

With a new account, two wrong submissions leave the counter at two and the account active. A correct third submission resets the counter. Three subsequent wrong submissions lock the account, revoke its sessions, and generate one lockout event. The correct password now receives the same public failure message as an incorrect password. An authenticated administrator selects Unlock, confirms, and submits a CSRF-protected request. The account returns to active with zero failures, and the event records the administrator. In temporary mode a stored UTC expiry enables the same reset when the app next checks the due lock.

Common errors include doing the counter read before reserving the transaction, letting a failed or blocked login reset the counter, trusting a role supplied by the browser, checking authorization only in JavaScript, omitting CSRF on recovery, exposing hashes in diagnostics, and leaving a logged-out token valid on the server.

The tests cover correct and incorrect guesses, dummy work, independent counters, concurrent failures, restart persistence, temporary expiry, admin authorization, recovery audit identity, token rotation, expiry, logout replay, and user visibility boundaries.

## Viva questions and answers

1. **What is authentication?** It verifies the identity implied by a credential.
2. **What is authorization?** It determines which operations an authenticated identity can perform.
3. **Why use PBKDF2?** It raises the cost of each offline password guess.
4. **Why store a salt?** It makes independently generated verifiers differ for the same password.
5. **Is the salt secret?** No. It supplies uniqueness and is stored beside the verifier.
6. **What are the parameters?** 600,000 HMAC-SHA256 iterations, a 16-byte salt and a 32-byte derived digest for new accounts.
7. **Why compare digests with compare_digest?** It avoids an early exit based on matching prefixes.
8. **Does that make every response take the same time?** No. Database operations, throttling and other branches can still differ.
9. **Why perform dummy derivation?** It narrows a timing difference between nonexistent accounts and failed passwords.
10. **Why return a generic error?** It reduces the direct feedback available for identifying valid accounts.
11. **When does the counter increment?** On a wrong password for an active account through the matching sign-in portal.
12. **When does the account lock?** On its third consecutive wrong password.
13. **What resets the counter?** Valid login, due temporary expiry, or administrator recovery.
14. **Can a correct password bypass a lock?** The lock check rejects sign-in before verifying the stored credential.
15. **What persists across restarts?** The SQLite account, audit, session and throttling records persist. Existing cookies also need the same signing key.
16. **How do simultaneous attempts behave?** SQLite serializes writers before they read and update the same counter.
17. **Why keep lock testing separate from rate limiting?** Lockout uses consecutive account failures. Throttling limits all requests by username and source IP over time.
18. **Can lockout cause denial of service?** Yes. Someone can intentionally submit wrong passwords for a known username.
19. **How do permanent and timed locks differ?** A permanent lock requires recovery. A timed lock has a stored expiry.
20. **Where does the ADMIN role come from?** The persisted account created through the interactive CLI command.
21. **What stops an ordinary user calling the recovery endpoint directly?** The route checks the live session and ADMIN role on the server.
22. **Why rotate the session on sign-in?** A new token separates the authenticated session from previously issued state.
23. **Why hash session tokens in the database?** A leaked session table would contain digests in place of direct bearer tokens.
24. **What does CSRF protection do?** It requires an attacker-unpredictable token associated with the browser's session before a POST is processed.
25. **Why is logout server-side?** Deleting the live session record makes a copied cookie unusable after logout.
26. **How is administrative recovery attributed?** An audit record references the authenticated administrator and UTC timestamp.
27. **Why are timestamps stored in UTC?** They can be filtered consistently across clients and displayed locally.
28. **How does migration handle an existing lock?** It preserves the state and any timestamp already stored for expiry.
29. **What protects audit CSV users?** Values starting with spreadsheet formula characters are escaped before export.
30. **Can the audit database prove records were never changed?** SQLite stores records, and filesystem access can still change them. The app has no tamper-evident audit mechanism.

## Two-minute presentation script

My role covers authentication and access control. A login request begins with a CSRF check. The service opens an immediate SQLite transaction so multiple attempts cannot all read the same failed-attempt value. It checks rate limits and account status before deriving a candidate with the account's stored salt and iteration count. A constant-time digest comparison decides whether the submitted password matches.

On success, I clear the counter and record the event. Flask rotates the browser's session state and creates a server-side session record with an expiry. On failure, I increment the counter. The third incorrect password locks the account and invalidates its sessions. Permanent recovery is the default. Timed lockout uses a persisted expiry and can be enabled for a demo.

Only an administrator with a live session can recover an account. The operation clears the counter and writes the administrator's identity into the audit record. The SOC dashboard reads its data from SQLite. Automated tests demonstrate concurrent lockout, user versus administrator authorization, and the invalidation of expired or logged-out sessions.

## Practical sequence

Register a synthetic user and sign in successfully. Sign out and submit the wrong password three times. Try the correct password while locked. Sign in as the administrator in a separate browser profile, show the account in the SOC dashboard, then unlock it and inspect the audit entry. Sign the user in again and run the synthetic salt demonstration.
