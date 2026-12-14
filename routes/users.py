"""User discovery and contacts API routes (never exposes private email or hashes)."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

import db
from routes import serialize_user_public, verified_required

users_bp = Blueprint("users", __name__, url_prefix="/api/users")


@users_bp.route("/search", methods=["GET"])
@verified_required
def search_users(user):
    q = (request.args.get("q") or "").strip()
    if len(q) < 1:
        rows = db.query_all(
            """
            SELECT id, unique_uid, username, display_name, avatar_color, bio, is_online, last_seen
            FROM users
            WHERE is_verified = 1 AND id != %s
            ORDER BY is_online DESC, display_name ASC
            LIMIT 25
            """,
            (user["id"],),
        )
    else:
        like_q = f"%{q}%"
        rows = db.query_all(
            """
            SELECT id, unique_uid, username, display_name, avatar_color, bio, is_online, last_seen
            FROM users
            WHERE is_verified = 1
              AND id != %s
              AND (username LIKE %s OR unique_uid LIKE %s OR display_name LIKE %s)
            ORDER BY is_online DESC, username ASC
            LIMIT 25
            """,
            (user["id"], like_q, like_q.upper(), like_q),
        )
    return jsonify({"users": [serialize_user_public(r) for r in rows]})


@users_bp.route("/contacts", methods=["GET"])
@verified_required
def list_contacts(user):
    rows = db.query_all(
        """
        SELECT DISTINCT u.id, u.unique_uid, u.username, u.display_name, u.avatar_color, u.bio, u.is_online, u.last_seen
        FROM users u
        JOIN conversation_members cm_other ON cm_other.user_id = u.id
        JOIN conversation_members cm_me ON cm_me.conversation_id = cm_other.conversation_id
        WHERE cm_me.user_id = %s AND u.id != %s AND u.is_verified = 1
        ORDER BY u.is_online DESC, u.display_name ASC
        """,
        (user["id"], user["id"]),
    )
    return jsonify({"contacts": [serialize_user_public(r) for r in rows]})
