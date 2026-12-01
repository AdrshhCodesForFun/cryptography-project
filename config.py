import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def settings():
    demo = os.getenv("AUTHGUARD_DEMO") == "1"
    database_name = "authguard-demo.db" if demo else "authguard.db"
    return {
        "DATABASE": str(ROOT / "instance" / database_name) if demo else os.getenv(
            "AUTHGUARD_DATABASE", str(ROOT / "instance" / database_name)
        ),
        "DEMO_MODE": demo,
        "SECRET_KEY": os.getenv("AUTHGUARD_SECRET_KEY"),
        "LOCKOUT_POLICY": os.getenv("AUTHGUARD_LOCKOUT_POLICY", "permanent"),
        "LOCKOUT_SECONDS": int(os.getenv("AUTHGUARD_LOCKOUT_SECONDS", "600")),
        "USERNAME_PATTERN": os.getenv("AUTHGUARD_USERNAME_PATTERN", r"[A-Za-z0-9_.-]{3,32}"),
        "SESSION_SECONDS": 1800,
        "SESSION_COOKIE_SECURE": os.getenv("AUTHGUARD_HTTPS") == "1",
        "SESSION_COOKIE_NAME": "authguard_demo" if demo else "authguard",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "TRUSTED_HOSTS": os.getenv("AUTHGUARD_TRUSTED_HOSTS", "127.0.0.1,localhost").split(","),
        "MAX_CONTENT_LENGTH": 16384,
    }
