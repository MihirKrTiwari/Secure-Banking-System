"""
alerts.py
=========
Pillar 9: Real-Time Security Alerts.
Creates an Alert row the moment a security-relevant event happens
(login, password change, large transfer, lockout). The dashboard polls
/api/alerts/unread-count every few seconds to show a live badge, which is
what "real-time" means in a request/response web app without a push server.
"""
from extensions import db
from models import Alert


def raise_alert(user_id: int, category: str, message: str):
    alert = Alert(user_id=user_id, category=category, message=message)
    db.session.add(alert)
    db.session.commit()
    return alert
