"""
security.py
============
Central place for every security primitive used by the app, so each of the
10 pillars maps to a small, auditable function instead of being scattered
across routes.
"""
import re
import bcrypt
import hashlib
import secrets
from cryptography.fernet import Fernet
from flask import current_app


# ---------------------------------------------------------------------------
# Pillar 1: Strong Password Policy
# ---------------------------------------------------------------------------
PASSWORD_RULES = [
    (r".{10,}", "Be at least 10 characters long"),
    (r"[A-Z]", "Contain an uppercase letter"),
    (r"[a-z]", "Contain a lowercase letter"),
    (r"\d", "Contain a digit"),
    (r"[!@#$%^&*(),.?\":{}|<>_\-+=]", "Contain a special character"),
]


def password_policy_errors(password: str):
    """Return a list of unmet password rules (empty list = password is valid)."""
    errors = []
    for pattern, message in PASSWORD_RULES:
        if not re.search(pattern, password):
            errors.append(message)
    return errors


# ---------------------------------------------------------------------------
# Pillar 2: Advanced Password Hashing (bcrypt, salted, adaptive cost)
# ---------------------------------------------------------------------------
def hash_password(plain_password: str) -> str:
    # bcrypt generates a fresh random salt per call and embeds it in the hash,
    # so two users with the same password never produce the same hash.
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Pillar 3: Multi-Factor Authentication (OTP)
# ---------------------------------------------------------------------------
def generate_otp() -> str:
    length = current_app.config["OTP_LENGTH"]
    # secrets.randbelow is CSPRNG-backed, unlike random.randint
    return "".join(str(secrets.randbelow(10)) for _ in range(length))


def hash_otp(otp: str) -> str:
    # OTPs are short-lived and low-entropy, so they're hashed with a fast,
    # salted hash (sha256 + per-otp salt) rather than bcrypt, which is
    # reserved for long-lived account passwords.
    salt = secrets.token_hex(8)
    digest = hashlib.sha256((salt + otp).encode()).hexdigest()
    return f"{salt}${digest}"


def verify_otp(otp: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$")
    except ValueError:
        return False
    return hashlib.sha256((salt + otp).encode()).hexdigest() == digest


# ---------------------------------------------------------------------------
# Pillar 7: Data-at-rest encryption for sensitive fields (account numbers, etc.)
# ---------------------------------------------------------------------------
def _fernet() -> Fernet:
    return Fernet(current_app.config["FIELD_ENCRYPTION_KEY"])


def encrypt_field(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt_field(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()


# ---------------------------------------------------------------------------
# Pillar 8: Tamper-evident audit logging (hash chain, blockchain-style)
# ---------------------------------------------------------------------------
def compute_log_hash(prev_hash: str, actor: str, action: str, details: str, timestamp: str) -> str:
    payload = f"{prev_hash}|{actor}|{action}|{details}|{timestamp}"
    return hashlib.sha256(payload.encode()).hexdigest()
