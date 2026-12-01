# Automated test report

The isolated Python suite exercised cryptographic parameters, salted digest verification, absence of plaintext in SQLite, input validation, role assignment, login and reset, concurrent lockout, restart persistence, temporary expiry, rate limiting, session rotation and revocation, CSRF, audit attribution, CSV escaping, migration, protected dashboard data, and the synthetic cryptography page.

```text
python -B -m unittest discover -s tests -v
Ran 47 tests in 38.621s
OK
```

The suite is also Pytest-compatible. Pytest was unavailable in the workspace and package installation failed because the package index could not be reached. The Flask integration tests use the built-in HTTP test client.

The development server started on loopback with debug disabled. Node verified JavaScript syntax and exercised dashboard rendering, charts, and clearing stale data after authorization expires using a simulated DOM. Visual layout was not checked in a live browser.

The legacy import processed all five workspace accounts and preserved the original JSON and its backup. A Git inclusion check excluded the database, credential JSON, audit data, backups, and screenshots.
