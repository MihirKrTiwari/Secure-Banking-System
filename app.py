import os
import click
from flask import Flask
from flask_login import current_user

from config import Config, BASE_DIR
from extensions import db, login_manager, csrf
from models import User
from security import hash_password, encrypt_field
from audit import log_event
from backup import start_auto_backup


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    from routes.auth import auth_bp
    from routes.bank import bank_bp
    from routes.admin import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(bank_bp)
    app.register_blueprint(admin_bp)

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    @app.context_processor
    def inject_globals():
        return {"current_year": __import__("datetime").datetime.utcnow().year}

    @app.errorhandler(403)
    def forbidden(e):
        from flask import render_template
        return render_template("error.html", code=403, message="You don't have permission to view this page."), 403

    @app.errorhandler(404)
    def not_found(e):
        from flask import render_template
        return render_template("error.html", code=404, message="Page not found."), 404

    with app.app_context():
        os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
        db.create_all()
        _seed_admin_if_needed()

    # Pillar 10: kick off recurring background backups for the life of the process
    start_auto_backup(app)

    @app.cli.command("seed-admin")
    def seed_admin_cmd():
        _seed_admin_if_needed(force_print=True)

    return app


def _seed_admin_if_needed(force_print=False):
    if User.query.filter_by(role="admin").first():
        if force_print:
            click.echo("An admin account already exists.")
        return
    admin = User(
        full_name="System Administrator",
        email="admin@securebank.local",
        username="admin",
        password_hash=hash_password("Admin#2026Secure"),
        account_number_enc=encrypt_field("AC0000000001"),
        balance_cents=0,
        role="admin",
    )
    db.session.add(admin)
    db.session.commit()
    log_event(actor="system", action="ADMIN_SEEDED", details="Default admin account created")
    msg = "Seeded default admin -> username: admin | password: Admin#2026Secure (CHANGE IMMEDIATELY)"
    if force_print:
        click.echo(msg)
    else:
        print(msg)
