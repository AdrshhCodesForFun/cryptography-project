import csv
import hashlib
import io
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps

import click
from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.exceptions import SecurityError

from authentication import audit, expire_lockouts, login_user, recover_account, register_user
from config import settings
from database import connect, initialize
from security import generate_salt, hash_password

ACCOUNT_FIELDS = "user_id, username, full_name, role, is_locked, failed_attempts, locked_at, lockout_until, created_at, last_login"
SUCCESS = ("LOGIN_SUCCESS", "ADMIN_LOGIN_SUCCESS")
FAILURE = ("LOGIN_FAILED", "ADMIN_LOGIN_FAILED", "UNKNOWN_USER_ATTEMPT", "LOCKED_LOGIN_ATTEMPT")
EVENTS = (*SUCCESS, *FAILURE, "REGISTER_SUCCESS", "REGISTER_FAILED", "ACCOUNT_LOCKED", "ACCOUNT_UNLOCKED",
          "TEMPORARY_LOCKOUT_EXPIRED", "FAILED_ATTEMPTS_RESET", "UNAUTHORIZED_ACCESS", "LOGOUT", "RATE_LIMIT_TRIGGERED")


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def paged(db, query, parameters, page):
    rows = db.execute(query + " LIMIT 26 OFFSET ?", (*parameters, (page - 1) * 25)).fetchall()
    return rows[:25], len(rows) > 25


def dashboard_metrics(db, hours, now):
    since = now - hours * 3600
    groups = db.execute(
        """SELECT event_type, COUNT(*) AS amount FROM auth_logs WHERE timestamp >= ? GROUP BY event_type""",
        (since,),
    )
    counts = {row["event_type"]: row["amount"] for row in groups}
    success = sum(counts.get(event, 0) for event in SUCCESS)
    failed = sum(counts.get(event, 0) for event in FAILURE)
    users, locked = db.execute("SELECT COUNT(*), COALESCE(SUM(is_locked),0) FROM users").fetchone()
    trends = db.execute(
        """SELECT date(timestamp,'unixepoch') AS day,
           SUM(event_type IN (?,?)) AS success,
           SUM(event_type IN (?,?,?,?)) AS failed
           FROM auth_logs WHERE timestamp >= ? GROUP BY day ORDER BY day""",
        (*SUCCESS, *FAILURE, since),
    )
    targets = db.execute(
        """SELECT username, COUNT(*) AS failures FROM auth_logs
           WHERE timestamp >= ? AND event_type IN (?,?,?,?) AND username <> ''
           GROUP BY username COLLATE NOCASE ORDER BY failures DESC, username LIMIT 8""",
        (since, *FAILURE),
    )
    recent = db.execute(
        """SELECT l.username,l.event_type,l.timestamp,l.description,u.is_locked
           FROM auth_logs l LEFT JOIN users u ON u.user_id=l.user_id
           WHERE l.timestamp >= ? ORDER BY l.log_id DESC LIMIT 10""",
        (since,),
    )
    lockouts = db.execute(
        """SELECT username,timestamp,description FROM auth_logs WHERE event_type='ACCOUNT_LOCKED'
           AND timestamp >= ? ORDER BY log_id DESC LIMIT 8""",
        (since,),
    )
    return {
        "metrics": {"Registered": users, "Active": users - locked, "Locked": locked,
                    "Attempts": success + failed, "Successful": success, "Failed": failed,
                    "Lockouts": counts.get("ACCOUNT_LOCKED", 0),
                    "Success rate": round(100 * success / (success + failed), 1) if success + failed else None},
        "trends": [dict(row) for row in trends], "targets": [dict(row) for row in targets],
        "recent": [dict(row) for row in recent], "lockouts": [dict(row) for row in lockouts],
    }


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(settings())
    app.config.update(overrides or {})
    app.secret_key = app.secret_key or secrets.token_hex(32)
    if app.config["LOCKOUT_POLICY"] not in {"permanent", "temporary"} or app.config["LOCKOUT_SECONDS"] <= 0:
        raise ValueError("Invalid lockout configuration")
    re.compile(app.config["USERNAME_PATTERN"])
    initialize(app.config["DATABASE"])

    @app.template_filter("utc")
    def display_time(value):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if value is not None else "—"

    @app.context_processor
    def inject():
        return {"csrf": session.get("csrf"), "events": EVENTS}

    @app.before_request
    def request_security():
        g.user = None
        if isinstance(request.routing_exception, SecurityError):
            raise request.routing_exception
        token = session.get("sid")
        if token:
            with connect(app.config["DATABASE"]) as db:
                g.user = db.execute(
                    """SELECT u.user_id,u.username,u.full_name,u.role,u.last_login,u.created_at
                       FROM sessions s JOIN users u USING(user_id)
                       WHERE s.token_hash=? AND s.expires_at>? AND u.is_locked=0""",
                    (token_hash(token), int(time.time())),
                ).fetchone()
            if g.user is None:
                session.clear()
        if request.method == "POST":
            supplied = request.form.get("csrf", "").encode()
            if not session.get("csrf") or not secrets.compare_digest(supplied, session["csrf"].encode()):
                abort(400, "Invalid or expired form token.")
        elif request.endpoint != "static" and "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(sqlite3.Error)
    def database_error(error):
        app.logger.error("Database operation failed (%s)", type(error).__name__)
        return render_template("error.html", code=503, message="Database unavailable. Try again shortly."), 503

    @app.errorhandler(SecurityError)
    def untrusted_host(_error):
        return Response("Invalid request host.", status=400, mimetype="text/plain")

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def client_error(error):
        return render_template("error.html", code=error.code, message=error.description), error.code

    def protected(role=None):
        def decorate(view):
            @wraps(view)
            def require_role(*args, **kwargs):
                if g.user is None or (role is not None and g.user["role"] != role):
                    with connect(app.config["DATABASE"], write=True) as db:
                        audit(db, "UNAUTHORIZED_ACCESS", g.user["username"] if g.user else "",
                              "Protected route denied", ip=request.remote_addr,
                              user_id=g.user["user_id"] if g.user else None)
                    abort(403 if g.user else 401)
                return view(*args, **kwargs)
            return require_role
        return decorate

    def sign_in(admin=False):
        mode = "admin" if admin else "login"
        key = f"{mode}_feedback"
        feedback = session.get(key, {})
        if request.method == "GET":
            if request.args.get("switch") or feedback.get("until", 0) and feedback["until"] <= time.time():
                feedback = {}
            if feedback.get("blocked"):
                with connect(app.config["DATABASE"]) as db:
                    row = db.execute("SELECT is_locked FROM users WHERE username=? AND role=?",
                                     (feedback["username"], "ADMIN" if admin else "USER")).fetchone()
                if row and not row["is_locked"]:
                    feedback = {}
            if not feedback:
                session.pop(key, None)
            return render_template("auth.html", mode=mode, feedback=feedback)
        username = request.form.get("username", "")
        result = login_user(app.config, username, request.form.get("password", ""),
                            admin=admin, ip=request.remote_addr)
        if not result.ok:
            count = feedback.get("count", 0) if feedback.get("username", "").casefold() == username.casefold() else 0
            feedback = {"username": username[:32], "count": min(3, count + 1)}
            if feedback["count"] == 3 and not result.retry_after:
                feedback["blocked"] = True
                if app.config["LOCKOUT_POLICY"] == "temporary":
                    feedback["until"] = int(time.time()) + app.config["LOCKOUT_SECONDS"]
                with connect(app.config["DATABASE"]) as db:
                    row = db.execute("SELECT lockout_until FROM users WHERE username=? AND role=? AND is_locked=1",
                                     (username, "ADMIN" if admin else "USER")).fetchone()
                if row:
                    feedback["until"] = row["lockout_until"]
            session[key] = feedback
            code = 429 if result.retry_after else 401
            headers = {"Retry-After": str(result.retry_after)} if result.retry_after else {}
            message = f"Too many requests. Try again in {result.retry_after} seconds." if result.retry_after else result.message
            return render_template("auth.html", mode=mode, feedback=feedback, error=message), code, headers
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with connect(app.config["DATABASE"], write=True) as db:
            if session.get("sid"):
                db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(session["sid"]),))
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            cursor = db.execute(
                """INSERT INTO sessions(token_hash,user_id,expires_at)
                   SELECT ?,user_id,? FROM users WHERE user_id=? AND is_locked=0""",
                (token_hash(token), now + app.config["SESSION_SECONDS"], result.user_id),
            )
            if not cursor.rowcount:
                return render_template("auth.html", mode="admin" if admin else "login", error="Sign-in failed."), 401
        session.clear()
        session.update(sid=token, csrf=secrets.token_urlsafe(32))
        return redirect(url_for("soc" if admin else "user_home"))

    @app.get("/")
    def index():
        if not g.user:
            return redirect(url_for("login"))
        return redirect(url_for("soc" if g.user["role"] == "ADMIN" else "user_home"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        return sign_in()

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        return sign_in(admin=True)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("auth.html", mode="register")
        result = register_user(app.config, *(request.form.get(key, "") for key in ("name", "username", "password", "confirmation")),
                               ip=request.remote_addr)
        if result.ok:
            return redirect(url_for("login", registered=1))
        return render_template("auth.html", mode="register", error=result.message), 400

    @app.post("/logout")
    @protected()
    def logout():
        with connect(app.config["DATABASE"], write=True) as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(session["sid"]),))
            audit(db, "LOGOUT", g.user["username"], "Session revoked", user_id=g.user["user_id"], ip=request.remote_addr)
        session.clear()
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @protected()
    def user_home():
        with connect(app.config["DATABASE"]) as db:
            recent = db.execute(
                "SELECT event_type,timestamp,description FROM auth_logs WHERE user_id=? ORDER BY log_id DESC LIMIT 12",
                (g.user["user_id"],),
            ).fetchall()
        return render_template("user.html", recent=recent)

    @app.get("/admin")
    @protected("ADMIN")
    def soc():
        return render_template("soc.html")

    @app.get("/api/admin/dashboard")
    @protected("ADMIN")
    def dashboard_api():
        hours = request.args.get("hours", 24, type=int)
        if hours not in (24, 168, 720):
            abort(400)
        now = int(time.time())
        with connect(app.config["DATABASE"], write=True) as db:
            expire_lockouts(db, now)
            return jsonify(dashboard_metrics(db, hours, now))

    @app.get("/admin/accounts")
    @protected("ADMIN")
    def accounts():
        term = request.args.get("q", "")[:64]
        status = request.args.get("status", "")
        page = max(1, min(100000, request.args.get("page", 1, type=int)))
        with connect(app.config["DATABASE"], write=True) as db:
            expire_lockouts(db, int(time.time()))
            rows, more = paged(
                db, "SELECT " + ACCOUNT_FIELDS + """ FROM users WHERE instr(lower(username),lower(?))>0
                AND (?='' OR is_locked=?) ORDER BY username""",
                (term, status if status in ("active", "locked") else "", int(status == "locked")), page,
            )
        return render_template("accounts.html", rows=rows, more=more, page=page)

    @app.post("/admin/accounts/<int:user_id>/recover")
    @protected("ADMIN")
    def recover(user_id):
        if not recover_account(app.config, user_id, g.user["user_id"], request.remote_addr):
            abort(404)
        return redirect(url_for("accounts", recovered=1))

    def audit_query():
        try:
            begin = int(datetime.strptime(request.args["start"], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()) if request.args.get("start") else 0
            end = int(datetime.strptime(request.args["end"], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()) + 86400 if request.args.get("end") else 253402300799
        except (ValueError, OverflowError):
            abort(400, "Enter a valid date range.")
        if begin >= end:
            abort(400, "The start date must precede the end date.")
        sql = """SELECT l.username,l.event_type,l.timestamp,l.description,l.ip_address,a.username AS actor
                 FROM auth_logs l LEFT JOIN users a ON a.user_id=l.performed_by
                 WHERE l.timestamp>=? AND l.timestamp<? AND (?='' OR l.event_type=?)
                 AND instr(lower(l.username),lower(?))>0 AND
                 instr(lower(l.username || ' ' || l.description),lower(?))>0 ORDER BY l.log_id DESC"""
        event = request.args.get("event", "")[:64]
        return sql, (begin, end, event, event, request.args.get("username", "")[:64], request.args.get("q", "")[:128])

    @app.get("/admin/audit")
    @protected("ADMIN")
    def audit_logs():
        page = max(1, min(100000, request.args.get("page", 1, type=int)))
        with connect(app.config["DATABASE"]) as db:
            rows, more = paged(db, *audit_query(), page)
        return render_template("audit.html", rows=rows, page=page, more=more)

    @app.get("/admin/audit.csv")
    @protected("ADMIN")
    def audit_csv():
        data = io.StringIO()
        writer = csv.writer(data)
        writer.writerow(("username", "event_type", "timestamp_utc", "description", "ip_address", "actor"))
        with connect(app.config["DATABASE"]) as db:
            for row in db.execute(*audit_query()):
                fields = [display_time(value) if key == "timestamp" else str(value or "") for key, value in dict(row).items()]
                writer.writerow(["'" + value if value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@")) else value for value in fields])
        return Response(data.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=authguard-audit.csv"})

    @app.route("/crypto", methods=["GET", "POST"])
    def crypto():
        example = None
        if request.method == "POST":
            sample = "Synthetic classroom passphrase"
            salt_one, salt_two = generate_salt(), generate_salt()
            first, second = hash_password(sample, salt_one), hash_password(sample, salt_two)
            candidate = hash_password(sample, salt_one)
            example = (sample, salt_one, salt_two, first, second, candidate, secrets.compare_digest(first, candidate))
        return render_template("crypto.html", example=example)

    @app.cli.command("init-admin")
    def init_admin():
        username = click.prompt("Administrator username")
        name = click.prompt("Full name")
        password = click.prompt("Password (at least 15 characters)", hide_input=True, confirmation_prompt=True)
        result = register_user(app.config, name, username, password, password, admin=True)
        if not result.ok:
            raise click.ClickException(result.message)
        click.echo("Administrator created.")

    @app.cli.command("seed-demo")
    def seed_demo():
        if not app.config["DEMO_MODE"]:
            raise click.ClickException("Set AUTHGUARD_DEMO=1 to use the separate demo database.")
        prompt = click.prompt("Password for the two synthetic user accounts", hide_input=True, confirmation_prompt=True)
        with connect(app.config["DATABASE"]) as db:
            if db.execute("SELECT 1 FROM users WHERE username IN ('demo-active', 'demo-locked')").fetchone():
                raise click.ClickException("Demo users already exist.")
        for name in ("demo-active", "demo-locked"):
            result = register_user(app.config, name, name, prompt, prompt)
            if not result.ok:
                raise click.ClickException(result.message)
            login_user(app.config, name, prompt)
        for _ in range(3):
            login_user(app.config, "demo-locked", secrets.token_urlsafe(24))
        click.echo("Created demo-active and demo-locked using the normal authentication workflows.")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=8000)
