"""Blueprint registration and shared auth/extension helpers."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import jsonify, session

import db


def get_current_user() -> dict[str, Any] | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = db.query_one(
        """
        SELECT id, unique_uid, username, email, display_name, avatar_color, bio,
               is_verified, is_online, last_seen, created_at
        FROM users
        WHERE id = %s
        """,
        (user_id,),
    )
    return user


def serialize_user_public(row: dict[str, Any]) -> dict[str, Any]:
    """Return safe public user profile without email, password hash, or sensitive fields."""
    last_seen = row.get("last_seen")
    return {
        "id": row["id"],
        "unique_uid": row["unique_uid"],
        "username": row["username"],
        "display_name": row["display_name"],
        "avatar_color": row.get("avatar_color") or "#0f766e",
        "bio": row.get("bio") or "",
        "is_online": bool(row.get("is_online")),
        "last_seen": last_seen.isoformat() if hasattr(last_seen, "isoformat") else last_seen,
    }


def serialize_user_self(row: dict[str, Any]) -> dict[str, Any]:
    data = serialize_user_public(row)
    data["email"] = row["email"]
    data["is_verified"] = bool(row.get("is_verified"))
    created = row.get("created_at")
    data["created_at"] = created.isoformat() if hasattr(created, "isoformat") else created
    return data


def verified_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Ensure request comes from an authenticated and email-verified user."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = get_current_user()
        if not user:
            return jsonify({"error": "Authentication required."}), 401
        if not user.get("is_verified"):
            return jsonify({"error": "Account email verification required.", "needs_verification": True}), 403
        return fn(user, *args, **kwargs)

    return wrapper
