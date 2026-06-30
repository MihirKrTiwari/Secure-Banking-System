from functools import wraps
from flask import abort
from flask_login import current_user


def admin_required(view):
    """Pillar 5: Role-Based Access Control. Blocks any non-admin, logged-in
    or not, from reaching admin-only routes (principle of least privilege)."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped
