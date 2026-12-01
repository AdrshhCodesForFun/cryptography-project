# Project report

## Problem and objectives

Password systems must resist credential disclosure and limit repeated login attempts. AuthGuard demonstrates salted password verification, account lockout after three consecutive failures, privileged recovery, and visibility into authentication events. A separate laboratory page uses synthetic passwords to expose the intermediate values that real account pages keep private.

## Implementation

Flask handles request routing and Jinja rendering. A SQLite transaction updates account and audit state as one operation. HTML, CSS and JavaScript render the SOC dashboard from authorized database-backed responses. The dashboard includes authentication outcomes, daily trends, current account status, targeted usernames, and recent lockouts. See [architecture](ARCHITECTURE.md), [security analysis](SECURITY_ANALYSIS.md), and [test results](TEST_REPORT.md).

Registration validates full name, username, password length and confirmation. A random 128-bit salt and 600,000 PBKDF2-HMAC-SHA256 iterations produce a 256-bit verifier. Sign-in derives a candidate using the account's saved parameters and compares digests using `hmac.compare_digest`. Successful sign-in resets the counter. Failed sign-in increments the account-specific counter. The third failure locks the account and invalidates sessions.

Administrators authenticate through a separate sign-in page. Server-side role checks protect SOC metrics, account recovery, audit views, and CSV export. Audit records include event type, UTC time, source where available, and the acting administrator for recovery. Local views render times in the browser's timezone. CSV uses UTC and neutralizes formula prefixes.

## Comparison

| Area | Previous Python project | Java reference as described | Upgraded Python project |
| --- | --- | --- | --- |
| Credentials | PBKDF2 and JSON | SQLite storage | PBKDF2 and SQLite with legacy import |
| Interface | CLI and local browser console | Graphical interface and SOC dashboard | CLI plus user portal and role-protected SOC dashboard |
| Recovery | Temporary lockout and startup admin key | Administrator-controlled unlock | Permanent by default, optional timed lockout, authorized recovery |
| Access control | Local HTTP console and admin key | Administrative authorization weaknesses mentioned in brief | Database-backed sessions, role checks, CSRF and logout revocation |
| Evidence | Isolated Python tests | Automated tests | Temporary database tests with concurrency, sessions and migration |

The Java source was unavailable for direct comparison. The comparison uses the supplied description.

## Team responsibilities

1. Member 1 explains registration, password validation, salts, PBKDF2, and the synthetic cryptography lab.
2. Member 2 demonstrates credential verification, counter updates, lockout, roles, sessions, recovery, and audit tests.
3. Member 3 demonstrates integration, monitoring, charts, and the end-to-end sequence.

Further work includes TLS deployment, testing under realistic load, stronger rate-limit storage for multi-host use, and more durable audit retention.
