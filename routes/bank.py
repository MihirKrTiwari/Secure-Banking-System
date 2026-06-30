from datetime import datetime

from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app, jsonify
from flask_login import login_required, current_user

from extensions import db
from models import User, Transaction, Alert
from security import decrypt_field, password_policy_errors, hash_password, verify_password
from audit import log_event
from alerts import raise_alert

bank_bp = Blueprint("bank", __name__)


@bank_bp.route("/")
@login_required
def dashboard():
    account_number = decrypt_field(current_user.account_number_enc)
    recent_txns = (
        Transaction.query.filter(
            (Transaction.sender_id == current_user.id) | (Transaction.receiver_id == current_user.id)
        )
        .order_by(Transaction.timestamp.desc())
        .limit(5)
        .all()
    )
    recent_alerts = (
        Alert.query.filter_by(user_id=current_user.id)
        .order_by(Alert.created_at.desc())
        .limit(5)
        .all()
    )
    return render_template(
        "dashboard.html",
        account_number=account_number,
        recent_txns=recent_txns,
        recent_alerts=recent_alerts,
    )


@bank_bp.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer():
    if request.method == "POST":
        recipient_identifier = request.form.get("recipient", "").strip().lower()
        amount_str = request.form.get("amount", "").strip()
        description = request.form.get("description", "").strip()[:200]

        try:
            amount = float(amount_str)
        except ValueError:
            flash("Enter a valid amount.", "danger")
            return render_template("transfer.html")

        if amount <= 0:
            flash("Amount must be greater than zero.", "danger")
            return render_template("transfer.html")

        # Pillar 6: SQL Injection Prevention.
        # This is a parameterized query via the SQLAlchemy ORM: recipient_identifier
        # is bound as a parameter, never concatenated into SQL text, so input like
        # "' OR '1'='1" is treated as a literal string, not executable SQL.
        recipient = User.query.filter(
            (User.username == recipient_identifier) | (User.email == recipient_identifier)
        ).first()

        if not recipient:
            flash("Recipient not found.", "danger")
            return render_template("transfer.html")
        if recipient.id == current_user.id:
            flash("You can't transfer money to yourself.", "danger")
            return render_template("transfer.html")

        amount_cents = int(round(amount * 100))
        if amount_cents > current_user.balance_cents:
            flash("Insufficient funds.", "danger")
            return render_template("transfer.html")

        current_user.balance_cents -= amount_cents
        recipient.balance_cents += amount_cents

        flagged = amount >= current_app.config["LARGE_TRANSACTION_THRESHOLD"]
        txn = Transaction(
            sender_id=current_user.id,
            receiver_id=recipient.id,
            amount_cents=amount_cents,
            description=description,
            flagged_large=flagged,
        )
        db.session.add(txn)
        db.session.commit()

        log_event(
            actor=current_user.username,
            action="TRANSFER",
            details=f"{amount:.2f} -> {recipient.username}" + (" [LARGE]" if flagged else ""),
        )
        raise_alert(
            current_user.id, "TRANSFER",
            f"You sent ${amount:,.2f} to {recipient.full_name}." + (" This was a large transaction." if flagged else "")
        )
        raise_alert(recipient.id, "TRANSFER", f"You received ${amount:,.2f} from {current_user.full_name}.")

        # Pillar 9: Real-Time Security Alert for high-value transactions
        if flagged:
            raise_alert(
                current_user.id, "LARGE_TXN",
                f"Security check: a transfer of ${amount:,.2f} exceeded the ${current_app.config['LARGE_TRANSACTION_THRESHOLD']:,} threshold."
            )
            log_event(actor=current_user.username, action="LARGE_TXN_FLAGGED", details=f"${amount:,.2f}")

        flash(f"${amount:,.2f} sent to {recipient.full_name}.", "success")
        return redirect(url_for("bank.dashboard"))

    return render_template("transfer.html")


@bank_bp.route("/history")
@login_required
def history():
    txns = (
        Transaction.query.filter(
            (Transaction.sender_id == current_user.id) | (Transaction.receiver_id == current_user.id)
        )
        .order_by(Transaction.timestamp.desc())
        .all()
    )
    return render_template("history.html", txns=txns)


@bank_bp.route("/alerts")
@login_required
def alerts():
    user_alerts = Alert.query.filter_by(user_id=current_user.id).order_by(Alert.created_at.desc()).all()
    Alert.query.filter_by(user_id=current_user.id, is_read=False).update({"is_read": True})
    db.session.commit()
    return render_template("alerts.html", alerts=user_alerts)


@bank_bp.route("/api/alerts/unread-count")
@login_required
def unread_alert_count():
    count = Alert.query.filter_by(user_id=current_user.id, is_read=False).count()
    return jsonify({"unread": count})


@bank_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    account_number = decrypt_field(current_user.account_number_enc)
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")

        if not verify_password(current_password, current_user.password_hash):
            flash("Current password is incorrect.", "danger")
            return render_template("profile.html", account_number=account_number)

        if new_password != confirm:
            flash("New passwords do not match.", "danger")
            return render_template("profile.html", account_number=account_number)

        errors = password_policy_errors(new_password)
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("profile.html", account_number=account_number)

        current_user.password_hash = hash_password(new_password)
        db.session.commit()

        log_event(actor=current_user.username, action="PASSWORD_CHANGED", details="")
        raise_alert(current_user.id, "PASSWORD_CHANGE", "Your password was changed.")
        flash("Password updated.", "success")
        return redirect(url_for("bank.profile"))

    return render_template("profile.html", account_number=account_number)
