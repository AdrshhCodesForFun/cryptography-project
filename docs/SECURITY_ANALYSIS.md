# Security analysis

| Risk | Control and trade-off |
| --- | --- |
| Offline guessing after credential storage disclosure | Random salts and a slow KDF increase per-guess cost. Long passphrases remain important. |
| Bursts of repeated online guesses | Fixed-window username and IP throttling and a transaction-protected three-failure counter. Requests can burst across window boundaries. |
| Account lockout abuse | Authorized recovery and a configurable timed mode. Permanent lockout leaves administrator accounts subject to denial of service. Establish a local recovery operator for classroom use. |
| Username discovery | Sign-in uses generic failures and dummy derivation. Registration intentionally gives duplicate-name feedback, and timing remains observable. |
| Session theft or fixation | Rotate token and CSRF on login, store token digests, expire sessions, revoke them on logout or lockout, and set HttpOnly and SameSite cookies. Enable Secure for HTTPS. |
| Forged requests and privilege escalation | Require CSRF for POSTs and a live administrator session on sensitive endpoints. Public registration assigns USER. |
| Content injection | Jinja escaping, DOM text rendering, a self-only content policy, and formula prefix neutralization on CSV exports. |
| Database write interleaving | SQLite reserves the writer before reading mutable authentication state. This makes the transition atomic but serializes password derivations on this system. |
| Local disclosure and tampering | Keep databases and backups outside Git and in a restricted directory. SQLite logs are not cryptographically tamper-evident. |

The classroom server defaults to local HTTP. Configure HTTPS, a stable secret, explicit trusted hosts, supervisor and production server, Windows ACLs, and log retention before broader deployment. The app does not trust forwarded IP headers. Configure a trusted reverse-proxy boundary separately if deploying behind one. The cryptography laboratory hashes fixed synthetic data and never reads a real credential record.
