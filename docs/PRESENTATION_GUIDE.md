# Classroom presentation guide

1. Start the application in its isolated demo mode and initialize an administrator.
2. Register a new synthetic account. Explain the requirement for a long passphrase.
3. Sign in successfully, show the user dashboard, and sign out.
4. Attempt three incorrect passwords and then the correct password. The browser shows generic feedback.
5. In a separate browser profile sign in as the administrator. Show the locked account, failed-attempt counter, and audit events.
6. Confirm Unlock, verify the actor in the audit log, and sign in again as the user.
7. Open the cryptography lab. Run the synthetic demonstration and show the different hashes for different salts. Compare the correct candidate using salt A.
8. Show the automated test summary and explain how the concurrent test validates the three-attempt threshold.

Keep the two profiles separate to avoid replacing the user session with the administrator session. If demonstrating repeatedly in a short period, account and IP throttling may require waiting for the next minute or registering a fresh synthetic username. Optionally seed the isolated database before the session to show real chart data without manually entering each event.
