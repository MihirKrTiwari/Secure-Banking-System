"""
backup.py
=========
Pillar 10: Automated Backup and Recovery.
Copies the live SQLite file into /backups with a timestamped name, both on
a recurring background timer and on-demand from the admin panel. restore()
lets an admin roll the live database back to any previous snapshot.
"""
import os
import shutil
import threading
from datetime import datetime
from flask import current_app
from extensions import db
from models import BackupRecord


def _db_path(app):
    uri = app.config["SQLALCHEMY_DATABASE_URI"]
    return uri.replace("sqlite:///", "")


def run_backup(app, triggered_by="manual"):
    os.makedirs(app.config["BACKUP_DIR"], exist_ok=True)
    src = _db_path(app)
    if not os.path.exists(src):
        return None
    stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"bank_backup_{stamp}.db"
    dest = os.path.join(app.config["BACKUP_DIR"], filename)
    shutil.copy2(src, dest)

    record = BackupRecord(
        filename=filename,
        triggered_by=triggered_by,
        size_bytes=os.path.getsize(dest),
    )
    db.session.add(record)
    db.session.commit()
    return record


def restore_backup(app, filename):
    backup_path = os.path.join(app.config["BACKUP_DIR"], filename)
    if not os.path.exists(backup_path):
        raise FileNotFoundError(filename)
    dest = _db_path(app)
    # Snapshot the current (possibly compromised) state before overwriting, just in case.
    safety_copy = dest + ".pre-restore"
    shutil.copy2(dest, safety_copy)
    shutil.copy2(backup_path, dest)


def start_auto_backup(app):
    """Kick off a repeating background timer that backs the DB up every
    AUTO_BACKUP_MINUTES minutes, for the lifetime of the process."""
    interval_seconds = app.config["AUTO_BACKUP_MINUTES"] * 60

    def _tick():
        with app.app_context():
            run_backup(app, triggered_by="auto")
        timer = threading.Timer(interval_seconds, _tick)
        timer.daemon = True
        timer.start()

    timer = threading.Timer(interval_seconds, _tick)
    timer.daemon = True
    timer.start()
