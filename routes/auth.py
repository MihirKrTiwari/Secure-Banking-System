import secrets
from datetime import datetime, timedelta

from flask import Blueprint, render_template, redirect, url_for, request, flash, session, current_app
from flask_login import login_user, logout_user, login_required, current_user

from extensions import db
from models import User
from security import (
    password_policy_errors, hash_password, verify_password,
    generate_otp, hash_otp, verify_otp as check_otp, encrypt_field,
)
from audit import log_event
from alerts import raise_alert

auth_bp = Blueprint("auth", __name__)


def _generate_account_number() -> str:
    return "AC" + "".join(secrets.choice("0123456789") for _ in range(10))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("bank.dashboard"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        errors = []
        if not full_name or not email or not username:
            errors.append("All fields are required.")
        if password != confirm:
            errors.append("Passwords do not match.")

        # Pillar 1: Strong Password Policy enforced server-side
        errors += password_policy_errors(password)

        if User.query.filter_by(email=email).first():
            errors.append("An account with that email already exists.")
        if User.query.filter_by(username=username).first():
            errors.append("That username is taken.")

        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("register.html", form=request.form)

        account_number = _generate_account_number()
        user = User(
            full_name=full_name,
            email=email,
            username=username,
            password_hash=hash_password(password),   # Pillar 2: bcrypt
            account_number_enc=encrypt_field(account_number),  # Pillar 7: encryption at rest
            balance_cents=0,
            role="customer",
        )
        db.session.add(user)
        db.session.commit()

        log_event(actor=username, action="USER_REGISTERED", details=f"New account {account_number}")
        flash("Account created. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", form={})


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("bank.dashboard"))

    if request.method == "POST":
        identifier = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier)
        ).first()

        # Pillar 4: Account Lockout Mechanism
        if user and user.is_locked:
            remaining = int((user.locked_until - datetime.utcnow()).total_seconds() // 60) + 1
            flash(f"Account locked due to repeated failed logins. Try again in {remaining} minute(s).", "danger")
            log_event(actor=identifier, action="LOGIN_BLOCKED_LOCKED", details="Attempt while locked")
            return render_template("login.html")

        if user and verify_password(password, user.password_hash):
            # Correct password -> reset failure counter, but DON'T log in yet (MFA required)
            user.failed_attempts = 0
            otp = generate_otp()
            user.otp_hash = hash_otp(otp)
            user.otp_expires_at = datetime.utcnow() + timedelta(minutes=current_app.config["OTP_VALID_MINUTES"])
            user.otp_purpose = "login"
            db.session.commit()

            session["pending_user_id"] = user.id
            log_event(actor=user.username, action="PASSWORD_OK_AWAITING_OTP", details="")

            # DEMO ONLY: in production this OTP is delivered out-of-band via
            # SMS/email/authenticator app, never shown in the browser.
            flash(f"[DEMO MODE] Your one-time code is: {otp} (valid {current_app.config['OTP_VALID_MINUTES']} min)", "info")
            return redirect(url_for("auth.verify_otp"))

        # Wrong password or unknown user
        if user:
            user.failed_attempts += 1
            if user.failed_attempts >= current_app.config["MAX_FAILED_LOGINS"]:
                user.locked_until = datetime.utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
                raise_alert(user.id, "LOCKOUT", "Your account was locked after multiple failed login attempts.")
                log_event(actor=user.username, action="ACCOUNT_LOCKED", details=f"{user.failed_attempts} failed attempts")
            else:
                log_event(actor=user.username, action="LOGIN_FAILED", details=f"Attempt {user.failed_attempts}")
            db.session.commit()
        else:
            log_event(actor=identifier or "unknown", action="LOGIN_FAILED_UNKNOWN_USER", details="")

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@auth_bp.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    user_id = session.get("pending_user_id")
    if not user_id:
        return redirect(url_for("auth.login"))
    user = User.query.get(user_id)
    if not user:
        session.pop("pending_user_id", None)
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        code = request.form.get("otp", "").strip()

        if not user.otp_hash or not user.otp_expires_at or datetime.utcnow() > user.otp_expires_at:
            flash("Code expired. Please log in again.", "danger")
            log_event(actor=user.username, action="OTP_EXPIRED", details="")
            session.pop("pending_user_id", None)
            return redirect(url_for("auth.login"))

        if check_otp(code, user.otp_hash):
            # Pillar 3 complete: password + possession of OTP verified
            user.otp_hash = None
            user.otp_expires_at = None
            user.otp_purpose = None
            db.session.commit()
            session.pop("pending_user_id", None)

            login_user(user)
            log_event(actor=user.username, action="LOGIN_SUCCESS", details="")
            raise_alert(user.id, "LOGIN", "New sign-in to your account.")
            flash(f"Welcome back, {user.full_name}.", "success")
            return redirect(url_for("bank.dashboard"))

        log_event(actor=user.username, action="OTP_FAILED", details="")
        flash("Incorrect code. Please try again.", "danger")

    return render_template("verify_otp.html")


@auth_bp.route("/logout")
@login_required
def logout():
    log_event(actor=current_user.username, action="LOGOUT", details="")
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
