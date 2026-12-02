import re
import time
from dataclasses import dataclass

from database import connect
from security import generate_salt, hash_password, verify_password

MAX_ATTEMPTS = 3
MIN_PASSWORD = 8
MAX_PASSWORD = 256
DUMMY_SALT = generate_salt()
DUMMY_HASH = "0" * 64
PUBLIC_FAILURE = "Sign-in failed. Check your credentials or contact an administrator."


@dataclass(frozen=True)
class Result:
    ok: bool
    message: str
    user_id: int | None = None
    retry_after: int | None = None


def audit(db, event, username, description, *, user_id=None, ip=None, actor=None):
    db.execute(
        """INSERT INTO auth_logs(user_id, username, event_type, timestamp, ip_address, description, performed_by)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (user_id, username[:64], event, int(time.time()), ip, description, actor),
    )


def valid_input(value, limit):
    return isinstance(value, str) and len(value) <= limit and all(
        ord(char) >= 32 and not 0xD800 <= ord(char) <= 0xDFFF for char in value
    )


def register_user(config, name, username, password, confirmation, *, admin=False, ip=None):
    if not valid_input(name, 100) or not name.strip():
        error = "Enter a full name of 1 to 100 characters."
    elif not valid_input(username, 32) or not re.fullmatch(config["USERNAME_PATTERN"], username):
        error = "Enter a username matching the displayed requirements."
    elif not valid_input(password, MAX_PASSWORD) or len(password) < MIN_PASSWORD:
        error = f"Use a password of {MIN_PASSWORD} to {MAX_PASSWORD} characters."
    elif password != confirmation:
        error = "Passwords do not match."
    else:
        error = None

    label = username if valid_input(username, 32) else ""
    with connect(config["DATABASE"], write=True) as db:
        if error is None and db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            error = "That username is already registered."
        if error:
            audit(db, "REGISTER_FAILED", label, error, ip=ip)
            return Result(False, error)
        salt = generate_salt()
        cursor = db.execute(
            """INSERT INTO users(full_name, username, password_hash, salt, role, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (name.strip(), username, hash_password(password, salt), salt, "ADMIN" if admin else "USER", int(time.time())),
        )
        audit(db, "REGISTER_SUCCESS", username, "Account created", user_id=cursor.lastrowid, ip=ip)
        return Result(True, "Account created.", cursor.lastrowid)


def expire_lockouts(db, now):
    rows = db.execute(
        "SELECT user_id, username FROM users WHERE is_locked = 1 AND lockout_until <= ?", (now,)
    ).fetchall()
    db.execute(
        """UPDATE users SET is_locked=0, failed_attempts=0, locked_at=NULL, lockout_until=NULL
           WHERE is_locked=1 AND lockout_until <= ?""",
        (now,),
    )
    for row in rows:
        audit(db, "TEMPORARY_LOCKOUT_EXPIRED", row["username"], "Lockout expired", user_id=row["user_id"])


def rate_limit(db, username, ip, now):
    window = now // 60
    db.execute("DELETE FROM rate_limits WHERE window < ?", (window,))
    for scope, subject, limit in (("ip", ip or "cli", 30), ("account", username.casefold(), 6)):
        row = db.execute("SELECT count FROM rate_limits WHERE scope=? AND subject=?", (scope, subject)).fetchone()
        if row and row["count"] >= limit:
            return 60 - now % 60
        db.execute(
            """INSERT INTO rate_limits(scope, subject, window, count) VALUES (?, ?, ?, 1)
               ON CONFLICT(scope, subject) DO UPDATE SET count=count+1""",
            (scope, subject, window),
        )
    return None


def login_user(config, username, password, *, admin=False, ip=None):
    username = username if valid_input(username, 32) else ""
    password = password if valid_input(password, MAX_PASSWORD) else ""
    with connect(config["DATABASE"], write=True) as db:
        now = int(time.time())
        retry = rate_limit(db, username, ip, now)
        if retry is not None:
            audit(db, "RATE_LIMIT_TRIGGERED", username, "Login rate exceeded", ip=ip)
            return Result(False, PUBLIC_FAILURE, retry_after=retry)
        expire_lockouts(db, now)
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user is None or user["role"] != ("ADMIN" if admin else "USER"):
            verify_password(password, DUMMY_SALT, DUMMY_HASH)
            event = "ADMIN_LOGIN_FAILED" if admin else ("UNKNOWN_USER_ATTEMPT" if user is None else "LOGIN_FAILED")
            audit(db, event, username, "Credentials rejected", ip=ip)
            return Result(False, PUBLIC_FAILURE)
        uid = user["user_id"]
        if user["is_locked"]:
            verify_password(password, DUMMY_SALT, DUMMY_HASH)
            audit(db, "LOCKED_LOGIN_ATTEMPT", user["username"], "Sign-in rejected during lockout", user_id=uid, ip=ip)
            return Result(False, PUBLIC_FAILURE)
        if verify_password(password, user["salt"], user["password_hash"], user["hash_iterations"]):
            db.execute("UPDATE users SET failed_attempts=0, last_login=? WHERE user_id=?", (now, uid))
            if user["failed_attempts"]:
                audit(db, "FAILED_ATTEMPTS_RESET", user["username"], "Counter cleared after sign-in", user_id=uid, ip=ip)
            audit(db, "ADMIN_LOGIN_SUCCESS" if admin else "LOGIN_SUCCESS", user["username"], "Credentials verified", user_id=uid, ip=ip)
            return Result(True, "Signed in.", uid)
        attempts = user["failed_attempts"] + 1
        locked = attempts >= MAX_ATTEMPTS
        expires = now + config["LOCKOUT_SECONDS"] if locked and config["LOCKOUT_POLICY"] == "temporary" else None
        db.execute(
            "UPDATE users SET failed_attempts=?, is_locked=?, locked_at=?, lockout_until=? WHERE user_id=?",
            (attempts, locked, now if locked else None, expires, uid),
        )
        audit(db, "ADMIN_LOGIN_FAILED" if admin else "LOGIN_FAILED", user["username"], "Credentials rejected", user_id=uid, ip=ip)
        if locked:
            db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            audit(db, "ACCOUNT_LOCKED", user["username"], "Three consecutive incorrect passwords", user_id=uid, ip=ip)
        return Result(False, PUBLIC_FAILURE)


def recover_account(config, user_id, actor, ip):
    with connect(config["DATABASE"], write=True) as db:
        user = db.execute("SELECT username, is_locked FROM users WHERE user_id=?", (user_id,)).fetchone()
        if not user:
            return False
        db.execute(
            "UPDATE users SET failed_attempts=0, is_locked=0, locked_at=NULL, lockout_until=NULL WHERE user_id=?",
            (user_id,),
        )
        audit(db, "ACCOUNT_UNLOCKED" if user["is_locked"] else "FAILED_ATTEMPTS_RESET",
              user["username"], "Administrator recovered account", user_id=user_id, actor=actor, ip=ip)
        return True
