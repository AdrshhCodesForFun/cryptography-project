import json
import re
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import authentication as auth
import security
from app import create_app
from database import connect, initialize
from migrate_users import migrate

PASSWORD = "A distinct classroom passphrase"
WRONG = "An incorrect test passphrase"


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.salt = security.generate_salt()
        cls.digest = security.hash_password(PASSWORD, cls.salt)

    def test_salt_length(self):
        self.assertEqual(len(bytes.fromhex(self.salt)), 16)

    def test_salt_randomness(self):
        self.assertNotEqual(self.salt, security.generate_salt())

    def test_distinct_salt_digests(self):
        self.assertNotEqual(self.digest, security.hash_password(PASSWORD, security.generate_salt()))

    def test_same_salt_determinism(self):
        self.assertEqual(self.digest, security.hash_password(PASSWORD, self.salt))

    def test_correct_password(self):
        self.assertTrue(security.verify_password(PASSWORD, self.salt, self.digest))

    def test_incorrect_password(self):
        self.assertFalse(security.verify_password(WRONG, self.salt, self.digest))

    def test_digest_length(self):
        self.assertEqual(len(bytes.fromhex(self.digest)), 32)

    def test_work_factor(self):
        with patch.object(security.hashlib, "pbkdf2_hmac", wraps=security.hashlib.pbkdf2_hmac) as kdf:
            security.hash_password(PASSWORD, self.salt)
            self.assertEqual(kdf.call_args.args, ("sha256", PASSWORD.encode(), bytes.fromhex(self.salt), 600000))


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = create_app({"DATABASE": self.root / "test.db", "TESTING": True, "SECRET_KEY": "test-only",
                               "LOCKOUT_POLICY": "permanent", "LOCKOUT_SECONDS": 10, "DEMO_MODE": False})
        self.config = self.app.config
        self.client = self.app.test_client()

    def register(self, username="tester", password=PASSWORD, admin=False):
        return auth.register_user(self.config, "Test Person", username, password, password, admin=admin)

    def login(self, username="tester", password=PASSWORD):
        return auth.login_user(self.config, username, password)

    def user(self, username="tester"):
        with connect(self.config["DATABASE"]) as db:
            return db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def logs(self, event):
        with connect(self.config["DATABASE"]) as db:
            return db.execute("SELECT * FROM auth_logs WHERE event_type=?", (event,)).fetchall()

    def post(self, path, values, form=None):
        response = self.client.get(form or path)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', response.data).group(1).decode()
        return self.client.post(path, data={**values, "csrf": csrf})

    def web_login(self, username="tester", admin=False):
        return self.post("/admin/login" if admin else "/login", {"username": username, "password": PASSWORD})

    def lock(self):
        self.register()
        for _ in range(3):
            self.assertFalse(self.login(password=WRONG).ok)
        return self.user()

    def test_registration(self):
        self.assertTrue(self.register().ok)
        self.assertEqual(self.user()["failed_attempts"], 0)

    def test_duplicate_case_insensitive(self):
        self.register()
        self.assertFalse(self.register("TESTER").ok)

    def test_empty_username(self):
        self.assertFalse(self.register("").ok)

    def test_invalid_username(self):
        self.assertFalse(self.register("invalid name").ok)

    def test_sql_punctuation_rejected(self):
        self.assertFalse(self.register("name' OR 'a'='a").ok)
        self.assertTrue(self.register().ok)

    def test_short_password(self):
        self.assertFalse(self.register(password="abcdefg").ok)
        self.assertTrue(self.register(password="abcdefgh").ok)

    def test_mismatched_confirmation(self):
        self.assertFalse(auth.register_user(self.config, "Test Person", "tester", PASSWORD, WRONG).ok)

    def test_public_registration_forces_user_role(self):
        response = self.post("/register", {"name": "Test Person", "username": "tester", "password": PASSWORD,
                                          "confirmation": PASSWORD, "role": "ADMIN"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.user()["role"], "USER")

    def test_no_plaintext_storage(self):
        self.register()
        self.login(password=WRONG)
        account = self.user()
        self.assertTrue(security.verify_password(PASSWORD, account["salt"], account["password_hash"]))
        raw = Path(self.config["DATABASE"]).read_bytes()
        self.assertNotIn(PASSWORD.encode(), raw)
        self.assertNotIn(WRONG.encode(), raw)

    def test_unknown_user_dummy_verification(self):
        with patch.object(auth, "verify_password", wraps=auth.verify_password) as verify:
            self.assertEqual(self.login().message, auth.PUBLIC_FAILURE)
            verify.assert_called_once_with(PASSWORD, auth.DUMMY_SALT, auth.DUMMY_HASH)
        self.assertEqual(len(self.logs("UNKNOWN_USER_ATTEMPT")), 1)

    def test_failure_increments_counter_and_logs(self):
        self.register()
        self.assertFalse(self.login(password=WRONG).ok)
        self.assertEqual(self.user()["failed_attempts"], 1)
        self.assertEqual(len(self.logs("LOGIN_FAILED")), 1)

    def test_success_resets_and_logs(self):
        self.register()
        self.login(password=WRONG)
        self.assertTrue(self.login().ok)
        self.assertEqual(self.user()["failed_attempts"], 0)
        self.assertEqual(len(self.logs("FAILED_ATTEMPTS_RESET")), 1)
        self.assertEqual(len(self.logs("LOGIN_SUCCESS")), 1)

    def test_second_failure_stays_active(self):
        self.register()
        for _ in range(2):
            self.login(password=WRONG)
        self.assertFalse(self.user()["is_locked"])

    def test_third_failure_locks(self):
        self.assertTrue(self.lock()["is_locked"])
        self.assertEqual(len(self.logs("ACCOUNT_LOCKED")), 1)

    def test_correct_password_during_lockout(self):
        self.lock()
        self.assertFalse(self.login().ok)
        self.assertEqual(self.user()["failed_attempts"], 3)

    def test_lockout_survives_restart(self):
        self.lock()
        restarted = create_app(dict(self.config))
        self.assertFalse(auth.login_user(restarted.config, "tester", PASSWORD).ok)

    def test_independent_failure_counters(self):
        self.lock()
        self.register("other")
        self.assertTrue(self.login("other").ok)

    def test_concurrent_failures_lock_once(self):
        self.register()
        with ThreadPoolExecutor(max_workers=5) as executor:
            results = list(executor.map(lambda _: self.login(password=WRONG), range(5)))
        self.assertTrue(all(not response.ok for response in results))
        self.assertEqual(self.user()["failed_attempts"], 3)
        self.assertEqual(len(self.logs("ACCOUNT_LOCKED")), 1)

    def test_temporary_expiry(self):
        self.config["LOCKOUT_POLICY"] = "temporary"
        with patch("authentication.time.time", return_value=1200):
            self.assertEqual(self.lock()["lockout_until"], 1210)
        with patch("authentication.time.time", return_value=1209):
            self.assertFalse(self.login().ok)
        with patch("authentication.time.time", return_value=1210):
            self.assertTrue(self.login().ok)
        self.assertEqual(len(self.logs("TEMPORARY_LOCKOUT_EXPIRED")), 1)

    def test_rate_limit(self):
        with patch("authentication.time.time", return_value=1200):
            for _ in range(6):
                self.assertIsNone(self.login().retry_after)
            self.assertEqual(self.login().retry_after, 60)

    def test_unauthenticated_admin_rejected_and_audited(self):
        self.assertEqual(self.client.get("/admin").status_code, 401)
        self.assertEqual(len(self.logs("UNAUTHORIZED_ACCESS")), 1)

    def test_non_admin_dashboard_api_rejected(self):
        self.register()
        self.assertEqual(self.web_login().status_code, 302)
        self.assertEqual(self.client.get("/api/admin/dashboard").status_code, 403)

    def test_non_admin_recovery_rejected(self):
        account = self.lock()
        self.register("other")
        self.web_login("other")
        response = self.post(f"/admin/accounts/{account['user_id']}/recover", {}, form="/dashboard")
        self.assertEqual(response.status_code, 403)
        self.assertTrue(self.user()["is_locked"])

    def test_admin_recovers_and_logs_actor(self):
        account = self.lock()
        admin = self.register("operator", admin=True)
        self.assertEqual(self.web_login("operator", admin=True).status_code, 302)
        response = self.post(f"/admin/accounts/{account['user_id']}/recover", {}, form="/admin/accounts")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.user()["failed_attempts"], 0)
        self.assertEqual(self.logs("ACCOUNT_UNLOCKED")[0]["performed_by"], admin.user_id)
        self.assertTrue(self.login().ok)

    def test_ordinary_login_cannot_use_admin_credentials(self):
        self.register("operator", admin=True)
        self.assertEqual(self.web_login("operator").status_code, 401)

    def test_private_dashboard_isolated(self):
        self.register()
        self.register("private-other")
        self.web_login()
        response = self.client.get("/dashboard?username=private-other")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"private-other", response.data)

    def test_csrf_rejects_missing_token(self):
        self.client.get("/login")
        self.assertEqual(self.client.post("/login", data={"username": "tester"}).status_code, 400)

    def test_csrf_rotates_and_logout_revokes_session(self):
        self.register()
        self.client.get("/login")
        with self.client.session_transaction() as state:
            old_csrf = state["csrf"]
        self.assertEqual(self.web_login().status_code, 302)
        with self.client.session_transaction() as state:
            self.assertNotEqual(state["csrf"], old_csrf)
            old_sid = state["sid"]
        self.assertEqual(self.post("/logout", {}, form="/dashboard").status_code, 302)
        with self.client.session_transaction() as state:
            state["sid"] = old_sid
        self.assertEqual(self.client.get("/dashboard").status_code, 401)

    def test_session_expires(self):
        self.register()
        self.web_login()
        with connect(self.config["DATABASE"], write=True) as db:
            db.execute("UPDATE sessions SET expires_at=0")
        self.assertEqual(self.client.get("/dashboard").status_code, 401)

    def test_audit_timestamp(self):
        with patch("authentication.time.time", return_value=1700000000):
            self.register()
        self.assertEqual(self.logs("REGISTER_SUCCESS")[0]["timestamp"], 1700000000)

    def test_migration_preserves_credentials_and_lock(self):
        source = self.root / "users.json"
        salt = security.generate_salt()
        digest = security.hash_password(PASSWORD, salt)
        source.write_text(json.dumps({"olduser": {"password_hash": digest, "salt": salt,
                                                 "failed_attempts": 3, "locked": True}}))
        imported, skipped, backup = migrate(source, self.config["DATABASE"])
        self.assertEqual((imported, skipped), (1, 0))
        self.assertEqual(source.read_bytes(), backup.read_bytes())
        row = self.user("olduser")
        self.assertEqual((row["salt"], row["password_hash"], row["failed_attempts"], row["is_locked"]),
                         (salt, digest, 3, 1))
        self.assertFalse(self.login("olduser").ok)

    def test_initialization_is_repeatable(self):
        self.register()
        initialize(self.config["DATABASE"])
        self.assertIsNotNone(self.user())

    def test_soc_metrics_and_admin_pages(self):
        self.lock()
        self.register("operator", admin=True)
        self.web_login("operator", admin=True)
        for path in ("/admin", "/admin/accounts", "/admin/audit", "/admin/audit.csv"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        metrics = self.client.get("/api/admin/dashboard?hours=24").get_json()["metrics"]
        self.assertEqual((metrics["Locked"], metrics["Successful"], metrics["Failed"], metrics["Lockouts"]),
                         (1, 1, 3, 1))

    def test_csv_formula_prefix_is_escaped(self):
        self.register("operator", admin=True)
        self.web_login("operator", admin=True)
        with connect(self.config["DATABASE"], write=True) as db:
            auth.audit(db, "LOGIN_FAILED", "=cell", "Credentials rejected")
        self.assertIn(b"'=cell", self.client.get("/admin/audit.csv").data)

    def test_crypto_demo(self):
        self.assertIn(b"600,000", self.client.get("/crypto").data)
        response = self.post("/crypto", {})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Match", response.data)
        self.assertIn(b"Sample password", response.data)

    def test_browser_lockout_replaces_form_until_expiry(self):
        self.register()
        self.config["LOCKOUT_POLICY"] = "temporary"
        with patch("time.time", return_value=1800000000):
            for _ in range(3):
                response = self.post("/login", {"username": "tester", "password": WRONG})
            self.assertIn(b"Sign-in paused for tester", response.data)
            self.assertNotIn(b'name="password"', self.client.get("/login").data)
        with patch("time.time", return_value=1800000010):
            self.assertIn(b'name="password"', self.client.get("/login").data)
            self.assertEqual(self.web_login().status_code, 302)

    def test_cli_admin_initialization(self):
        runner = self.app.test_cli_runner()
        response = runner.invoke(args=["init-admin"], input=f"operator\nTest Operator\n{PASSWORD}\n{PASSWORD}\n")
        self.assertEqual(response.exit_code, 0, response.output)
        self.assertEqual(self.user("operator")["role"], "ADMIN")

    def test_demo_seed_requires_isolation(self):
        runner = self.app.test_cli_runner()
        self.assertNotEqual(runner.invoke(args=["seed-demo"]).exit_code, 0)
        self.config["DEMO_MODE"] = True
        result = runner.invoke(args=["seed-demo"], input=f"{PASSWORD}\n{PASSWORD}\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(self.user("demo-locked")["is_locked"])
        self.assertFalse(self.user("demo-active")["is_locked"])

    def test_cookie_flags_and_trusted_host(self):
        self.config["SESSION_COOKIE_SECURE"] = True
        response = self.client.get("/login")
        header = response.headers["Set-Cookie"]
        for flag in ("HttpOnly", "SameSite=Lax", "Secure"):
            self.assertIn(flag, header)
        self.assertEqual(self.client.get("/login", base_url="http://untrusted.example").status_code, 400)

    def test_account_pagination_and_search(self):
        self.register("operator", admin=True)
        self.web_login("operator", admin=True)
        with connect(self.config["DATABASE"], write=True) as db:
            db.executemany(
                "INSERT INTO users(full_name,username,password_hash,salt,created_at) VALUES (?,?,?,?,?)",
                [("Synthetic", f"demo-{number:02}", "unused", "unused", 1000) for number in range(27)],
            )
        first = self.client.get("/admin/accounts?q=demo")
        self.assertEqual(first.status_code, 200)
        self.assertIn(b"Next", first.data)
        second = self.client.get("/admin/accounts?q=demo&page=2")
        self.assertIn(b"demo-26", second.data)
        self.assertIn(b"Previous", second.data)


if __name__ == "__main__":
    unittest.main()
