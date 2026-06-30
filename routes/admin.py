import os
from flask import Blueprint, render_template, redirect, url_for, flash, current_app, send_from_directory

from extensions import db
from models import User, AuditLog, BackupRecord
from decorators import admin_required
from audit import log_event, verify_audit_chain
from backup import run_backup, restore_backup
from flask_login import login_required, current_user

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/")
@login_required
@admin_required
def panel():
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin.html", users=users)


@admin_bp.route("/users/<int:user_id>/toggle-role")
@login_required
@admin_required
def toggle_role(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You can't change your own role.", "danger")
        return redirect(url_for("admin.panel"))
    user.role = "admin" if user.role == "customer" else "customer"
    db.session.commit()
    log_event(actor=current_user.username, action="ROLE_CHANGED", details=f"{user.username} -> {user.role}")
    flash(f"{user.username} is now {user.role}.", "success")
    return redirect(url_for("admin.panel"))


@admin_bp.route("/users/<int:user_id>/toggle-active")
@login_required
@admin_required
def toggle_active(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You can't disable your own account.", "danger")
        return redirect(url_for("admin.panel"))
    user.is_active_flag = not user.is_active_flag
    db.session.commit()
    log_event(actor=current_user.username, action="ACCOUNT_STATUS_CHANGED",
              details=f"{user.username} active={user.is_active_flag}")
    flash(f"{user.username} {'enabled' if user.is_active_flag else 'disabled'}.", "success")
    return redirect(url_for("admin.panel"))


@admin_bp.route("/audit-log")
@login_required
@admin_required
def audit_log():
    entries = AuditLog.query.order_by(AuditLog.id.desc()).limit(200).all()
    is_valid, broken_at = verify_audit_chain()
    return render_template("audit_log.html", entries=entries, is_valid=is_valid, broken_at=broken_at)


@admin_bp.route("/backups")
@login_required
@admin_required
def backups():
    records = BackupRecord.query.order_by(BackupRecord.created_at.desc()).all()
    return render_template("backups.html", records=records,
                            auto_minutes=current_app.config["AUTO_BACKUP_MINUTES"])


@admin_bp.route("/backups/run")
@login_required
@admin_required
def trigger_backup():
    record = run_backup(current_app._get_current_object(), triggered_by="manual")
    if record:
        log_event(actor=current_user.username, action="BACKUP_CREATED", details=record.filename)
        flash(f"Backup created: {record.filename}", "success")
    else:
        flash("Backup failed: database file not found.", "danger")
    return redirect(url_for("admin.backups"))


@admin_bp.route("/backups/<path:filename>/download")
@login_required
@admin_required
def download_backup(filename):
    return send_from_directory(current_app.config["BACKUP_DIR"], filename, as_attachment=True)


@admin_bp.route("/backups/<path:filename>/restore")
@login_required
@admin_required
def restore(filename):
    try:
        restore_backup(current_app._get_current_object(), filename)
        log_event(actor=current_user.username, action="BACKUP_RESTORED", details=filename)
        flash(f"Database restored from {filename}. Restart the app to fully reload.", "success")
    except FileNotFoundError:
        flash("Backup file not found.", "danger")
    return redirect(url_for("admin.backups"))
