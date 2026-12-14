"""Authenticated Flask-SocketIO event handlers."""

from __future__ import annotations

from flask import session
from flask_socketio import SocketIO, join_room

import db


def register_socket_handlers(socketio: SocketIO) -> None:
    @socketio.on("connect")
    def on_connect():
        user_id = session.get("user_id")
        if not user_id:
            return False  # Reject unauthenticated socket connections

        user = db.query_one("SELECT id, is_verified, username FROM users WHERE id = %s", (user_id,))
        if not user or not user["is_verified"]:
            return False

        db.execute("UPDATE users SET is_online = 1, last_seen = NOW() WHERE id = %s", (user_id,))
        join_room(f"user_{user_id}")

        convs = db.query_all(
            "SELECT conversation_id FROM conversation_members WHERE user_id = %s",
            (user_id,),
        )
        for c in convs:
            join_room(f"conv_{c['conversation_id']}")

        socketio.emit("user_status", {"user_id": user_id, "is_online": True})

    @socketio.on("disconnect")
    def on_disconnect():
        user_id = session.get("user_id")
        if not user_id:
            return
        db.execute("UPDATE users SET is_online = 0, last_seen = NOW() WHERE id = %s", (user_id,))
        socketio.emit("user_status", {"user_id": user_id, "is_online": False})

    @socketio.on("join_conversation")
    def on_join_conversation(data):
        user_id = session.get("user_id")
        conv_id = (data or {}).get("conversation_id")
        if not user_id or not conv_id:
            return
        member = db.query_one(
            "SELECT id FROM conversation_members WHERE conversation_id = %s AND user_id = %s",
            (int(conv_id), user_id),
        )
        if member:
            join_room(f"conv_{int(conv_id)}")

    @socketio.on("typing")
    def on_typing(data):
        user_id = session.get("user_id")
        conv_id = (data or {}).get("conversation_id")
        if not user_id or not conv_id:
            return
        member = db.query_one(
            "SELECT id FROM conversation_members WHERE conversation_id = %s AND user_id = %s",
            (int(conv_id), user_id),
        )
        if member:
            socketio.emit(
                "user_typing",
                {
                    "conversation_id": int(conv_id),
                    "user_id": user_id,
                    "is_typing": bool((data or {}).get("is_typing")),
                },
                room=f"conv_{int(conv_id)}",
                include_self=False,
            )
