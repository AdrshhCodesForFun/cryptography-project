import argparse
import json
import math
import os
import re
import time
from pathlib import Path

from config import settings
from database import connect, initialize


def migrate(source, database):
    source = Path(source)
    if source.resolve() == Path(database).resolve():
        raise ValueError("The source and database must be different files.")
    raw = source.read_bytes()
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected an object of username records.")
    now = int(time.time())
    records = []
    for name, row in data.items():
        if not isinstance(row, dict) or not 1 <= len(name) <= 32 or not name.isascii() or not name.isprintable():
            raise ValueError("Invalid legacy user record.")
        salt, digest = row.get("salt"), row.get("password_hash")
        attempts, locked = row.get("failed_attempts", 0), row.get("locked", False)
        expiry = row.get("locked_until")
        if (not isinstance(salt, str) or not re.fullmatch(r"(?:[0-9a-f]{32}|[0-9a-f]{64})", salt)
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or type(attempts) is not int or not 0 <= attempts < 2**31
                or type(locked) is not bool
                or (expiry is not None and (type(expiry) not in (int, float) or not 0 <= expiry < 253402300799))):
            raise ValueError("Invalid legacy credential or lockout metadata.")
        records.append((name, name, digest, salt, attempts, locked, now if locked else None,
                        math.ceil(expiry) if locked and expiry is not None else None, now))
    backup = source.with_name(source.name + f".{time.time_ns()}.bak")
    with backup.open("xb") as file:
        file.write(raw)
    if os.name == "posix":
        backup.chmod(0o600)
    initialize(database)
    with connect(database, write=True) as db:
        before = db.total_changes
        db.executemany(
            """INSERT INTO users(full_name,username,password_hash,salt,failed_attempts,is_locked,
               locked_at,lockout_until,created_at) VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(username) DO NOTHING""", records,
        )
        imported = db.total_changes - before
    return imported, len(records) - imported, backup


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Import legacy JSON users as standard accounts.")
    parser.add_argument("source", nargs="?", default="users.json")
    parser.add_argument("--database", default=settings()["DATABASE"])
    args = parser.parse_args()
    try:
        imported, skipped, backup = migrate(args.source, args.database)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Migration stopped: {error}\n")
    print(f"Imported {imported}; skipped {skipped} existing usernames. Backup: {backup}")
