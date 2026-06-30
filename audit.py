"""
audit.py
========
Pillar 8: Tamper-Evident Audit Logging.

Every event is chained to the previous one (prev_hash -> hash), the same
technique blockchains use to make silent edits detectable. If anyone goes
into the database and changes or deletes a row, every hash after that point
stops matching, and verify_audit_chain() will report exactly where the
chain broke.
"""
from datetime import datetime
from flask import request
from extensions import db
from models import AuditLog
from security import compute_log_hash

GENESIS_HASH = "0" * 64


def log_event(actor: str, action: str, details: str = ""):
    last = AuditLog.query.order_by(AuditLog.id.desc()).first()
    prev_hash = last.hash if last else GENESIS_HASH
    timestamp = datetime.utcnow()

    entry_hash = compute_log_hash(prev_hash, actor, action, details, timestamp.isoformat())

    entry = AuditLog(
        timestamp=timestamp,
        actor=actor,
        action=action,
        details=details,
        ip_address=request.remote_addr if request else None,
        prev_hash=prev_hash,
        hash=entry_hash,
    )
    db.session.add(entry)
    db.session.commit()
    return entry


def verify_audit_chain():
    """Walk the full audit log and confirm every hash links correctly.
    Returns (is_valid: bool, broken_at_id: int|None)."""
    entries = AuditLog.query.order_by(AuditLog.id.asc()).all()
    prev_hash = GENESIS_HASH
    for entry in entries:
        expected = compute_log_hash(
            prev_hash, entry.actor, entry.action, entry.details or "", entry.timestamp.isoformat()
        )
        if entry.prev_hash != prev_hash or entry.hash != expected:
            return False, entry.id
        prev_hash = entry.hash
    return True, None
