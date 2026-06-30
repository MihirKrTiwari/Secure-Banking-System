# Ledgerstone Bank — Secure Banking Demo (Flask)

A working banking web app built for an undergraduate cybersecurity project.
It implements all 10 security pillars from your write-up, each as real,
working code rather than a UI mock — you can point your professor at the
exact file and line that does each thing.

## Run it locally

```bash
cd bankapp
python3 -m venv venv && source venv/bin/activate     # optional but recommended
pip install -r requirements.txt
python3 run.py
```

Open **http://localhost:5000**. A SQLite database (`instance/bank.db`) and
an encryption key (`instance/encryption.key`) are created automatically on
first run, along with a seeded admin account:

```
username: admin
password: Admin#2026Secure
```

**Change that password immediately** via Profile → Change password — it's
printed to the console on first run as a reminder.

## Project layout

```
bankapp/
├── app.py            # application factory, admin seeding
├── config.py         # all security policy constants live here
├── security.py       # password hashing, OTP, encryption primitives
├── audit.py          # tamper-evident audit log (hash chain)
├── alerts.py         # real-time alert creation
├── backup.py         # automated backup / restore
├── decorators.py     # @admin_required (RBAC enforcement)
├── models.py          # User, Transaction, AuditLog, Alert, BackupRecord
├── routes/
│   ├── auth.py        # register, login, OTP verification, logout
│   ├── bank.py         # dashboard, transfer, history, alerts, profile
│   └── admin.py         # user management, audit log, backups
├── templates/         # Jinja2 templates (the UI)
└── static/css/style.css
```

## How each pillar is implemented

| # | Pillar | Where | How |
|---|---|---|---|
| 1 | Strong password policy | `security.py: password_policy_errors()` | Regex rules: 10+ chars, upper, lower, digit, special char. Enforced server-side on register *and* password change. |
| 2 | Bcrypt password hashing | `security.py: hash_password()/verify_password()` | `bcrypt.gensalt(rounds=12)` — a fresh random salt per password, adaptive cost factor. |
| 3 | Multi-factor authentication | `routes/auth.py: login()/verify_otp()` | After password check, a 6-digit OTP is generated (`secrets.randbelow`), salted-hashed, and expires in 5 minutes. Login only completes after both factors pass. *(Demo mode displays the code on-screen instead of sending SMS/email — clearly labeled in the UI.)* |
| 4 | Account lockout | `models.py: User.is_locked`, `routes/auth.py: login()` | 5 failed attempts locks the account for 15 minutes (`config.py`). |
| 5 | Role-based access control | `decorators.py: admin_required`, `models.py: User.role` | Admin routes check `current_user.role == "admin"` server-side and return 403 otherwise — not just hidden buttons. |
| 6 | SQL injection prevention | every `routes/*.py` query | All queries go through the SQLAlchemy ORM with bound parameters (e.g. `User.query.filter(User.username == identifier)`), never raw string-concatenated SQL. |
| 7 | Data-at-rest encryption | `security.py: encrypt_field()/decrypt_field()` | Account numbers are encrypted with Fernet (AES-128-CBC + HMAC) before being stored; decrypted only when rendering a page to the owning user. |
| 8 | Tamper-evident audit logging | `audit.py` | Each log row hashes `(prev_hash + actor + action + details + timestamp)` with SHA-256, chaining every entry to the one before it — the same idea blockchains use. `verify_audit_chain()` walks the whole table and reports the exact row where tampering occurred. Try it: edit a row directly in the DB, then visit Admin → Audit log. |
| 9 | Real-time security alerts | `alerts.py`, dashboard polling | An `Alert` row is created on login, password change, and transfers over $50,000. The navbar badge polls `/api/alerts/unread-count` every 8 seconds. |
| 10 | Automated backup & recovery | `backup.py` | A background thread snapshots the SQLite file every 30 minutes; admins can also trigger a backup on demand and restore the live DB to any past snapshot from Admin → Backups. |

A few extras were added beyond the original list because they're standard
practice for a banking app and cheap to include: CSRF protection on every
form (Flask-WTF), and a `@login_required` guard on all account pages.

## Notes for your presentation

- The OTP being shown on-screen is **only** because this demo has no email/SMS
  provider configured — say so up front if asked. Swapping in a real
  provider (e.g. Twilio, SendGrid) is a one-function change in `routes/auth.py`.
- The Fernet encryption key lives in `instance/encryption.key` for the demo.
  In production it would live in a KMS or secrets manager, never beside the
  database file — `config.py` has a comment flagging this.
- `flask seed-admin` (run from the project root with `FLASK_APP=run.py`) will
  recreate the default admin if it's ever deleted.
