from datetime import datetime
from flask_login import UserMixin
from extensions import db


# ---------------------------------------------------------------------------
# Pillar 5: Role-Based Access Control -> User.role drives @admin_required
# Pillar 7: account_number_enc / national_id_enc are stored encrypted
# Pillar 4: failed_attempts / locked_until implement the lockout mechanism
# Pillar 3: otp_hash / otp_expires_at implement MFA
# ---------------------------------------------------------------------------
class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="customer")  # 'customer' | 'admin'

    # Sensitive PII -> stored as Fernet ciphertext, decrypted only on display
    account_number_enc = db.Column(db.String(300), nullable=False)
    balance_cents = db.Column(db.BigInteger, nullable=False, default=0)

    # Account lockout (Pillar 4)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    # MFA (Pillar 3)
    otp_hash = db.Column(db.String(140), nullable=True)
    otp_expires_at = db.Column(db.DateTime, nullable=True)
    otp_purpose = db.Column(db.String(30), nullable=True)  # 'login' | 'transfer'

    is_active_flag = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    sent_transactions = db.relationship(
        "Transaction", foreign_keys="Transaction.sender_id", backref="sender", lazy="dynamic"
    )
    received_transactions = db.relationship(
        "Transaction", foreign_keys="Transaction.receiver_id", backref="receiver", lazy="dynamic"
    )
    alerts = db.relationship("Alert", backref="user", lazy="dynamic")

    @property
    def is_active(self):
        return self.is_active_flag

    @property
    def balance(self):
        return self.balance_cents / 100

    @property
    def is_locked(self):
        return self.locked_until is not None and self.locked_until > datetime.utcnow()

    def __repr__(self):
        return f"<User {self.username} ({self.role})>"


class Transaction(db.Model):
    __tablename__ = "transactions"

    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    amount_cents = db.Column(db.BigInteger, nullable=False)
    description = db.Column(db.String(200))
    flagged_large = db.Column(db.Boolean, default=False)  # Pillar 9 trigger
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def amount(self):
        return self.amount_cents / 100


# ---------------------------------------------------------------------------
# Pillar 8: Tamper-evident audit log. Each row commits to the hash of the
# previous row, so altering or deleting any historical entry breaks the
# chain and is detectable by verify_audit_chain().
# ---------------------------------------------------------------------------
class AuditLog(db.Model):
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    actor = db.Column(db.String(120), nullable=False)      # username or 'system'
    action = db.Column(db.String(80), nullable=False)      # e.g. LOGIN_SUCCESS, TRANSFER
    details = db.Column(db.String(400))
    ip_address = db.Column(db.String(64))
    prev_hash = db.Column(db.String(64), nullable=False)
    hash = db.Column(db.String(64), nullable=False)


# ---------------------------------------------------------------------------
# Pillar 9: Real-time security alerts shown on the user's dashboard
# ---------------------------------------------------------------------------
class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    category = db.Column(db.String(40), nullable=False)  # LOGIN, PASSWORD_CHANGE, LARGE_TXN, LOCKOUT
    message = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_read = db.Column(db.Boolean, default=False)


# ---------------------------------------------------------------------------
# Pillar 10: Backup history, so admins can see proof backups actually ran
# ---------------------------------------------------------------------------
class BackupRecord(db.Model):
    __tablename__ = "backup_records"

    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200), nullable=False)
    triggered_by = db.Column(db.String(40), nullable=False)  # 'auto' | 'manual'
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    size_bytes = db.Column(db.Integer)
