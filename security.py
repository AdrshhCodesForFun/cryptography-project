
import hashlib
import secrets
import hmac

def generate_salt():
    return secrets.token_hex(16)

def hash_password(password, salt, iterations=600000):
    password_bytes = password.encode("utf-8")
    salt_bytes = bytes.fromhex(salt)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password_bytes,
        salt_bytes,
        iterations
    )

    return password_hash.hex()

def verify_password(password, salt, stored_hash, iterations=600000):
    new_hash = hash_password(password, salt, iterations)

    return hmac.compare_digest(new_hash, stored_hash)
