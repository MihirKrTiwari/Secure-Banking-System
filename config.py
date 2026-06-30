import os
from cryptography.fernet import Fernet

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # --- General ---
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-in-production")

    # --- Database (SQLite for the demo; swap SQLALCHEMY_DATABASE_URI for Postgres in prod) ---
    SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(BASE_DIR, "instance", "bank.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Pillar 7: Data-at-rest encryption key ---
    # In production this key belongs in a KMS / secrets manager, never on disk next to the DB.
    # For the demo we persist it to a local file so the same key survives app restarts.
    _KEY_PATH = os.path.join(BASE_DIR, "instance", "encryption.key")
    if not os.path.exists(_KEY_PATH):
        os.makedirs(os.path.dirname(_KEY_PATH), exist_ok=True)
        with open(_KEY_PATH, "wb") as f:
            f.write(Fernet.generate_key())
    with open(_KEY_PATH, "rb") as f:
        FIELD_ENCRYPTION_KEY = f.read()

    # --- Pillar 4: Account lockout policy ---
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15

    # --- Pillar 3: OTP / MFA policy ---
    OTP_LENGTH = 6
    OTP_VALID_MINUTES = 5

    # --- Pillar 9: Alert threshold ---
    LARGE_TRANSACTION_THRESHOLD = 50000  # flag transfers above this amount

    # --- Pillar 10: Backups ---
    BACKUP_DIR = os.path.join(BASE_DIR, "backups")
    AUTO_BACKUP_MINUTES = 30  # background backup cadence
