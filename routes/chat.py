"""Private messaging, group chat, read receipts, and anti-forwarding routes."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request, send_from_directory

import db
from config import Config
from routes import serialize_user_public, verified_required
from services.access_control import create_security_alert, log_access_event
from services.crypto_service import decrypt_text_aes_gcm, encrypt_text_aes_gcm

chat_bp = Blueprint("chat", __name__, url_prefix="/api")


def _get_socketio():
    return current_app.extensions.get("socketio")


def _is_conversation_member(conversation_id: int, user_id: int) -> bool:
    row = db.query_one(
        "SELECT id FROM conversation_members WHERE conversation_id = %s AND user_id = %s",
        (conversation_id, user_id),
    )
    return row is not None


def _decrypt_message_content(msg_row: dict[str, Any]) -> str:
    if msg_row["sharing_mode"] == "confidential" and msg_row.get("content_encrypted"):
        try:
            return decrypt_text_aes_gcm(
                msg_row["content_encrypted"],
                msg_row["nonce"],
                msg_row["auth_tag"],
                aad=f"conv:{msg_row['conversation_id']}",
            )
        except Exception:
            return "[Decryption Error]"
    return msg_row.get("content_plain") or ""


def serialize_message(row: dict[str, Any]) -> dict[str, Any]:
    file_info = None
    if row.get("file_id"):
        file_row = db.query_one(
            """
            SELECT id, file_ref, sender_id, original_filename, mime_type, file_size,
                   sharing_mode, is_encrypted, requires_otp, watermark_enabled,
                   allow_forwarding, available_from, expires_at, is_revoked, revoked_at, created_at
            FROM shared_files WHERE id = %s
            """,
            (row["file_id"],),
        )
        if file_row:
            file_info = {
                "id": file_row["id"],
                "file_ref": file_row["file_ref"],
                "sender_id": file_row["sender_id"],
                "original_filename": file_row["original_filename"],
                "mime_type": file_row["mime_type"],
                "file_size": file_row["file_size"],
                "sharing_mode": file_row["sharing_mode"],
                "is_encrypted": bool(file_row["is_encrypted"]),
                "requires_otp": bool(file_row["requires_otp"]),
                "watermark_enabled": bool(file_row["watermark_enabled"]),
                "allow_forwarding": bool(file_row["allow_forwarding"]),
                "available_from": file_row["available_from"].isoformat() if file_row.get("available_from") else None,
                "expires_at": file_row["expires_at"].isoformat() if file_row.get("expires_at") else None,
                "is_revoked": bool(file_row["is_revoked"]),
                "revoked_at": file_row["revoked_at"].isoformat() if file_row.get("revoked_at") else None,
            }

    return {
        "id": row["id"],
        "conversation_id": row["conversation_id"],
        "sender_id": row["sender_id"],
        "sender_username": row.get("sender_username"),
        "sender_display_name": row.get("sender_display_name"),
        "sender_uid": row.get("sender_uid"),
        "sender_avatar_color": row.get("sender_avatar_color"),
        "message_type": row["message_type"],
        "sharing_mode": row["sharing_mode"],
        "content": _decrypt_message_content(row),
        "file_id": row.get("file_id"),
        "file": file_info,
        "is_delivered": bool(row.get("is_delivered")),
        "is_read": bool(row.get("is_read")),
        "allow_forwarding": bool(row.get("allow_forwarding")),
        "created_at": row["created_at"].isoformat() if row.get("created_at") else None,
    }


@chat_bp.route("/conversations", methods=["GET"])
@verified_required
def list_conversations(user):
    convs = db.query_all(
        """
        SELECT c.id, c.type, c.created_at, c.updated_at
        FROM conversations c
        JOIN conversation_members cm ON cm.conversation_id = c.id
        WHERE cm.user_id = %s
        ORDER BY c.updated_at DESC
        """,
        (user["id"],),
    )

    result = []
    for conv in convs:
        conv_id = conv["id"]
        last_msg = db.query_one(
            """
            SELECT m.*, u.username AS sender_username, u.display_name AS sender_display_name,
                   u.unique_uid AS sender_uid, u.avatar_color AS sender_avatar_color
            FROM messages m
            JOIN users u ON u.id = m.sender_id
            WHERE m.conversation_id = %s
            ORDER BY m.id DESC LIMIT 1
            """,
            (conv_id,),
        )
        unread_row = db.query_one(
            """
            SELECT COUNT(*) AS cnt FROM messages
            WHERE conversation_id = %s AND sender_id != %s AND is_read = 0
            """,
            (conv_id, user["id"]),
        )

        item: dict[str, Any] = {
            "id": conv_id,
            "type": conv["type"],
            "updated_at": conv["updated_at"].isoformat() if conv.get("updated_at") else None,
            "unread_count": int((unread_row or {}).get("cnt") or 0),
            "last_message": serialize_message(last_msg) if last_msg else None,
        }

        if conv["type"] == "private":
            peer = db.query_one(
                """
                SELECT u.id, u.unique_uid, u.username, u.display_name, u.avatar_color, u.bio, u.is_online, u.last_seen
                FROM conversation_members cm
                JOIN users u ON u.id = cm.user_id
                WHERE cm.conversation_id = %s AND u.id != %s
                LIMIT 1
                """,
                (conv_id, user["id"]),
            )
            item["peer"] = serialize_user_public(peer) if peer else None
        else:
            grp = db.query_one(
                """
                SELECT g.*, gm.role AS my_role,
                       (SELECT COUNT(*) FROM group_members gm2 WHERE gm2.group_id = g.id) AS member_count
                FROM `groups` g
                LEFT JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = %s
                WHERE g.conversation_id = %s
                """,
                (user["id"], conv_id),
            )
            if grp:
                item["group"] = {
                    "id": grp["id"],
                    "name": grp["name"],
                    "description": grp["description"],
                    "avatar_url": f"/api/groups/avatar/{grp['avatar_filename']}" if grp.get("avatar_filename") else None,
                    "my_role": grp.get("my_role") or "member",
                    "member_count": int(grp.get("member_count") or 0),
                    "created_by": grp["created_by"],
                }
        result.append(item)

    return jsonify({"conversations": result})


@chat_bp.route("/conversations/private", methods=["POST"])
@verified_required
def start_private_conversation(user):
    data = request.get_json(silent=True) or {}
    recipient_id = data.get("recipient_id")
    if not recipient_id or int(recipient_id) == user["id"]:
        return jsonify({"error": "Valid recipient_id is required."}), 400

    recipient = db.query_one(
        "SELECT id, unique_uid, username, display_name, avatar_color, bio, is_online, last_seen, is_verified FROM users WHERE id = %s",
        (int(recipient_id),),
    )
    if not recipient or not recipient["is_verified"]:
        return jsonify({"error": "Recipient not found or not verified."}), 404

    a, b = sorted([user["id"], recipient["id"]])
    direct_key = f"{a}:{b}"

    existing = db.query_one("SELECT id FROM conversations WHERE direct_key = %s", (direct_key,))
    if existing:
        conv_id = existing["id"]
    else:
        conv_id = db.execute(
            "INSERT INTO conversations (type, direct_key, created_by) VALUES ('private', %s, %s)",
            (direct_key, user["id"]),
        )
        db.execute(
            "INSERT INTO conversation_members (conversation_id, user_id) VALUES (%s, %s), (%s, %s)",
            (conv_id, a, conv_id, b),
        )

    return jsonify({
        "conversation_id": conv_id,
        "type": "private",
        "peer": serialize_user_public(recipient),
    })


def _save_group_avatar(file_storage) -> str | None:
    if not file_storage or not file_storage.filename:
        return None
    ext = file_storage.filename.rsplit(".", 1)[-1].lower() if "." in file_storage.filename else ""
    if ext not in Config.ALLOWED_AVATAR_EXTENSIONS:
        raise ValueError("Group avatar must be PNG, JPG, JPEG, or WEBP.")
    filename = f"grp_{secrets.token_hex(8)}.{ext}"
    Config.ensure_directories()
    file_storage.save(str(Config.GROUP_AVATAR_DIR / filename))
    return filename


@chat_bp.route("/groups", methods=["POST"])
@verified_required
def create_group(user):
    if request.content_type and "multipart/form-data" in request.content_type:
        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip()
        raw_members = request.form.get("member_ids") or ""
        member_ids = [int(x) for x in raw_members.split(",") if x.strip().isdigit()]
        avatar_file = request.files.get("avatar")
    else:
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        description = (data.get("description") or "").strip()
        member_ids = [int(x) for x in (data.get("member_ids") or []) if str(x).isdigit()]
        avatar_file = None

    if not name or len(name) < 2:
        return jsonify({"error": "Group name must be at least 2 characters."}), 400

    try:
        avatar_filename = _save_group_avatar(avatar_file)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    unique_members = []
    for mid in member_ids:
        if mid != user["id"] and mid not in unique_members:
            u = db.query_one("SELECT id FROM users WHERE id = %s AND is_verified = 1", (mid,))
            if u:
                unique_members.append(mid)

    conv_id = db.execute(
        "INSERT INTO conversations (type, created_by) VALUES ('group', %s)",
        (user["id"],),
    )
    group_id = db.execute(
        "INSERT INTO `groups` (conversation_id, name, description, avatar_filename, created_by) VALUES (%s, %s, %s, %s, %s)",
        (conv_id, name[:100], description[:255], avatar_filename, user["id"]),
    )

    db.execute("INSERT INTO conversation_members (conversation_id, user_id) VALUES (%s, %s)", (conv_id, user["id"]))
    db.execute(
        "INSERT INTO group_members (group_id, user_id, role, added_by) VALUES (%s, %s, 'admin', %s)",
        (group_id, user["id"], user["id"]),
    )

    for mid in unique_members:
        db.execute("INSERT INTO conversation_members (conversation_id, user_id) VALUES (%s, %s)", (conv_id, mid))
        db.execute(
            "INSERT INTO group_members (group_id, user_id, role, added_by) VALUES (%s, %s, 'member', %s)",
            (group_id, mid, user["id"]),
        )

    db.execute(
        """
        INSERT INTO messages (conversation_id, sender_id, message_type, sharing_mode, content_plain, allow_forwarding)
        VALUES (%s, %s, 'system', 'normal', %s, 0)
        """,
        (conv_id, user["id"], f"Group '{name}' created by @{user['username']}."),
    )

    sio = _get_socketio()
    if sio:
        for uid in [user["id"], *unique_members]:
            sio.emit("group_updated", {"conversation_id": conv_id, "group_id": group_id}, room=f"user_{uid}")

    return jsonify({"conversation_id": conv_id, "group_id": group_id, "name": name}), 201


@chat_bp.route("/groups/avatar/<path:filename>", methods=["GET"])
@verified_required
def get_group_avatar(user, filename):
    safe_name = Path(filename).name
    target = Config.GROUP_AVATAR_DIR / safe_name
    if not target.exists():
        return jsonify({"error": "Avatar not found."}), 404
    return send_from_directory(str(Config.GROUP_AVATAR_DIR), safe_name)


@chat_bp.route("/groups/<int:group_id>", methods=["PUT"])
@verified_required
def update_group(user, group_id):
    grp = db.query_one("SELECT * FROM `groups` WHERE id = %s", (group_id,))
    if not grp:
        return jsonify({"error": "Group not found."}), 404

    admin_row = db.query_one(
        "SELECT role FROM group_members WHERE group_id = %s AND user_id = %s",
        (group_id, user["id"]),
    )
    if not admin_row or admin_row["role"] != "admin":
        return jsonify({"error": "Only group admins can update group settings."}), 403

    if request.content_type and "multipart/form-data" in request.content_type:
        name = (request.form.get("name") or grp["name"]).strip()
        description = (request.form.get("description") if request.form.get("description") is not None else grp["description"]).strip()
        avatar_file = request.files.get("avatar")
    else:
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or grp["name"]).strip()
        description = (data.get("description") if data.get("description") is not None else grp["description"]).strip()
        avatar_file = None

    if len(name) < 2:
        return jsonify({"error": "Group name must be at least 2 characters."}), 400

    avatar_filename = grp.get("avatar_filename")
    if avatar_file and avatar_file.filename:
        try:
            avatar_filename = _save_group_avatar(avatar_file)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    db.execute(
        "UPDATE `groups` SET name = %s, description = %s, avatar_filename = %s WHERE id = %s",
        (name[:100], description[:255], avatar_filename, group_id),
    )
    sio = _get_socketio()
    if sio:
        sio.emit("group_updated", {"conversation_id": grp["conversation_id"], "group_id": group_id}, room=f"conv_{grp['conversation_id']}")
    return jsonify({"message": "Group updated."})


@chat_bp.route("/groups/<int:group_id>/members", methods=["GET"])
@verified_required
def get_group_members(user, group_id):
    grp = db.query_one("SELECT * FROM `groups` WHERE id = %s", (group_id,))
    if not grp or not _is_conversation_member(grp["conversation_id"], user["id"]):
        return jsonify({"error": "Group not found or access denied."}), 404

    members = db.query_all(
        """
        SELECT u.id, u.unique_uid, u.username, u.display_name, u.avatar_color, u.bio, u.is_online, u.last_seen,
               gm.role, gm.joined_at
        FROM group_members gm
        JOIN users u ON u.id = gm.user_id
        WHERE gm.group_id = %s
        ORDER BY gm.role = 'admin' DESC, u.display_name ASC
        """,
        (group_id,),
    )
    formatted = []
    my_role = "member"
    for m in members:
        if m["id"] == user["id"]:
            my_role = m["role"]
        d = serialize_user_public(m)
        d["role"] = m["role"]
        d["joined_at"] = m["joined_at"].isoformat() if m.get("joined_at") else None
        formatted.append(d)

    return jsonify({
        "group": {
            "id": grp["id"],
            "conversation_id": grp["conversation_id"],
            "name": grp["name"],
            "description": grp["description"],
            "avatar_url": f"/api/groups/avatar/{grp['avatar_filename']}" if grp.get("avatar_filename") else None,
            "my_role": my_role,
        },
        "members": formatted,
    })


@chat_bp.route("/groups/<int:group_id>/members", methods=["POST"])
@verified_required
def add_group_member(user, group_id):
    grp = db.query_one("SELECT * FROM `groups` WHERE id = %s", (group_id,))
    if not grp:
        return jsonify({"error": "Group not found."}), 404

    admin_row = db.query_one(
        "SELECT role FROM group_members WHERE group_id = %s AND user_id = %s",
        (group_id, user["id"]),
    )
    if not admin_row or admin_row["role"] != "admin":
        return jsonify({"error": "Only group admins can add members."}), 403

    data = request.get_json(silent=True) or {}
    target_id = data.get("user_id")
    if not target_id:
        return jsonify({"error": "user_id is required."}), 400

    target = db.query_one("SELECT id, username FROM users WHERE id = %s AND is_verified = 1", (int(target_id),))
    if not target:
        return jsonify({"error": "Target user not found or unverified."}), 404

    exists = db.query_one("SELECT id FROM group_members WHERE group_id = %s AND user_id = %s", (group_id, target["id"]))
    if exists:
        return jsonify({"error": "User is already a member of this group."}), 409

    db.execute(
        "INSERT INTO conversation_members (conversation_id, user_id) VALUES (%s, %s)",
        (grp["conversation_id"], target["id"]),
    )
    db.execute(
        "INSERT INTO group_members (group_id, user_id, role, added_by) VALUES (%s, %s, 'member', %s)",
        (group_id, target["id"], user["id"]),
    )
    db.execute(
        """
        INSERT INTO messages (conversation_id, sender_id, message_type, sharing_mode, content_plain, allow_forwarding)
        VALUES (%s, %s, 'system', 'normal', %s, 0)
        """,
        (grp["conversation_id"], user["id"], f"@{target['username']} was added to the group by @{user['username']}."),
    )

    sio = _get_socketio()
    if sio:
        sio.emit("group_updated", {"conversation_id": grp["conversation_id"], "group_id": group_id}, room=f"user_{target['id']}")
        sio.emit("group_updated", {"conversation_id": grp["conversation_id"], "group_id": group_id}, room=f"conv_{grp['conversation_id']}")

    return jsonify({"message": f"@{target['username']} added to group."})


@chat_bp.route("/groups/<int:group_id>/members/<int:member_id>", methods=["DELETE"])
@verified_required
def remove_group_member(user, group_id, member_id):
    grp = db.query_one("SELECT * FROM `groups` WHERE id = %s", (group_id,))
    if not grp:
        return jsonify({"error": "Group not found."}), 404

    my_row = db.query_one(
        "SELECT role FROM group_members WHERE group_id = %s AND user_id = %s",
        (group_id, user["id"]),
    )
    if not my_row:
        return jsonify({"error": "Access denied."}), 403

    if member_id != user["id"] and my_row["role"] != "admin":
        return jsonify({"error": "Only group admins can remove other members."}), 403

    target = db.query_one("SELECT id, username FROM users WHERE id = %s", (member_id,))
    if not target:
        return jsonify({"error": "Member not found."}), 404

    # Prevent leaving the group without any admin if other members remain
    if my_row["role"] == "admin" and member_id == user["id"]:
        other_admin = db.query_one(
            "SELECT id FROM group_members WHERE group_id = %s AND user_id != %s AND role = 'admin' LIMIT 1",
            (group_id, user["id"]),
        )
        if not other_admin:
            next_member = db.query_one(
                "SELECT id, user_id FROM group_members WHERE group_id = %s AND user_id != %s ORDER BY id ASC LIMIT 1",
                (group_id, user["id"]),
            )
            if next_member:
                db.execute("UPDATE group_members SET role = 'admin' WHERE id = %s", (next_member["id"],))

    db.execute("DELETE FROM group_members WHERE group_id = %s AND user_id = %s", (group_id, member_id))
    db.execute(
        "DELETE FROM conversation_members WHERE conversation_id = %s AND user_id = %s",
        (grp["conversation_id"], member_id),
    )
    db.execute(
        """
        INSERT INTO messages (conversation_id, sender_id, message_type, sharing_mode, content_plain, allow_forwarding)
        VALUES (%s, %s, 'system', 'normal', %s, 0)
        """,
        (grp["conversation_id"], user["id"], f"@{target['username']} was removed from the group."),
    )

    sio = _get_socketio()
    if sio:
        sio.emit("group_updated", {"conversation_id": grp["conversation_id"], "group_id": group_id, "removed": True}, room=f"user_{member_id}")
        sio.emit("group_updated", {"conversation_id": grp["conversation_id"], "group_id": group_id}, room=f"conv_{grp['conversation_id']}")

    return jsonify({"message": "Member removed."})


@chat_bp.route("/conversations/<int:conv_id>/messages", methods=["GET"])
@verified_required
def get_messages(user, conv_id):
    if not _is_conversation_member(conv_id, user["id"]):
        return jsonify({"error": "Access denied to this conversation."}), 403

    # Mark incoming messages as read
    unread_rows = db.query_all(
        "SELECT id, sender_id FROM messages WHERE conversation_id = %s AND sender_id != %s AND is_read = 0",
        (conv_id, user["id"]),
    )
    if unread_rows:
        db.execute(
            "UPDATE messages SET is_read = 1, read_at = NOW() WHERE conversation_id = %s AND sender_id != %s AND is_read = 0",
            (conv_id, user["id"]),
        )
        sio = _get_socketio()
        if sio:
            sio.emit(
                "messages_read",
                {"conversation_id": conv_id, "reader_id": user["id"]},
                room=f"conv_{conv_id}",
            )

    rows = db.query_all(
        """
        SELECT m.*, u.username AS sender_username, u.display_name AS sender_display_name,
               u.unique_uid AS sender_uid, u.avatar_color AS sender_avatar_color
        FROM messages m
        JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = %s
        ORDER BY m.id ASC
        LIMIT 300
        """,
        (conv_id,),
    )
    return jsonify({"messages": [serialize_message(r) for r in rows]})


@chat_bp.route("/conversations/<int:conv_id>/messages", methods=["POST"])
@verified_required
def send_message(user, conv_id):
    if not _is_conversation_member(conv_id, user["id"]):
        return jsonify({"error": "Access denied to this conversation."}), 403

    data = request.get_json(silent=True) or {}
    content = (data.get("content") or "").strip()
    sharing_mode = (data.get("sharing_mode") or "confidential").strip().lower()
    if sharing_mode not in {"confidential", "normal"}:
        sharing_mode = "confidential"

    if not content:
        return jsonify({"error": "Message content cannot be empty."}), 400

    allow_forwarding = 0 if sharing_mode == "confidential" else 1
    if sharing_mode == "confidential":
        ct_b64, nonce_b64, tag_b64 = encrypt_text_aes_gcm(content, aad=f"conv:{conv_id}")
        content_plain = None
    else:
        ct_b64 = nonce_b64 = tag_b64 = None
        content_plain = content

    msg_id = db.execute(
        """
        INSERT INTO messages (
            conversation_id, sender_id, message_type, sharing_mode,
            content_plain, content_encrypted, nonce, auth_tag,
            is_delivered, delivered_at, allow_forwarding
        )
        VALUES (%s, %s, 'text', %s, %s, %s, %s, %s, 1, NOW(), %s)
        """,
        (conv_id, user["id"], sharing_mode, content_plain, ct_b64, nonce_b64, tag_b64, allow_forwarding),
    )
    db.execute("UPDATE conversations SET updated_at = NOW() WHERE id = %s", (conv_id,))

    row = db.query_one(
        """
        SELECT m.*, u.username AS sender_username, u.display_name AS sender_display_name,
               u.unique_uid AS sender_uid, u.avatar_color AS sender_avatar_color
        FROM messages m
        JOIN users u ON u.id = m.sender_id
        WHERE m.id = %s
        """,
        (msg_id,),
    )
    payload = serialize_message(row)

    sio = _get_socketio()
    if sio:
        sio.emit("new_message", payload, room=f"conv_{conv_id}")
        members = db.query_all("SELECT user_id FROM conversation_members WHERE conversation_id = %s", (conv_id,))
        for m in members:
            sio.emit("conversation_updated", {"conversation_id": conv_id}, room=f"user_{m['user_id']}")

    return jsonify({"message": payload}), 201


@chat_bp.route("/messages/<int:msg_id>/forward", methods=["POST"])
@verified_required
def forward_message(user, msg_id):
    msg = db.query_one("SELECT * FROM messages WHERE id = %s", (msg_id,))
    if not msg or not _is_conversation_member(msg["conversation_id"], user["id"]):
        return jsonify({"error": "Message not found or access denied."}), 404

    data = request.get_json(silent=True) or {}
    target_conv_id = data.get("target_conversation_id")

    sio = _get_socketio()

    # Anti-forwarding restriction check
    if msg["sharing_mode"] == "confidential" or not msg["allow_forwarding"]:
        if msg.get("file_id"):
            file_row = db.query_one("SELECT * FROM shared_files WHERE id = %s", (msg["file_id"],))
            if file_row:
                log_access_event(
                    file_row,
                    recipient_id=user["id"],
                    event_type="forward_blocked",
                    access_status="denied",
                    req=request,
                    details=f"Blocked forwarding attempt by @{user['username']} ({user['unique_uid']}).",
                    socketio=sio,
                )
        if msg["sender_id"] != user["id"]:
            create_security_alert(
                user_id=msg["sender_id"],
                actor_id=user["id"],
                file_id=msg.get("file_id"),
                alert_type="forward_blocked",
                severity="warning",
                title="Confidential Forwarding Attempt Blocked",
                message=f"@{user['username']} ({user['unique_uid']}) attempted to forward confidential content inside the app and was blocked.",
                socketio=sio,
            )
        return jsonify({
            "error": "Forwarding is disabled for confidential messages and files. This attempt has been logged."
        }), 403

    if not target_conv_id or not _is_conversation_member(int(target_conv_id), user["id"]):
        return jsonify({"error": "Valid target_conversation_id is required."}), 400

    plain = _decrypt_message_content(msg)
    new_id = db.execute(
        """
        INSERT INTO messages (conversation_id, sender_id, message_type, sharing_mode, content_plain, file_id, is_delivered, delivered_at, allow_forwarding)
        VALUES (%s, %s, %s, 'normal', %s, %s, 1, NOW(), 1)
        """,
        (int(target_conv_id), user["id"], msg["message_type"], plain, msg.get("file_id")),
    )
    db.execute("UPDATE conversations SET updated_at = NOW() WHERE id = %s", (int(target_conv_id),))

    new_row = db.query_one(
        """
        SELECT m.*, u.username AS sender_username, u.display_name AS sender_display_name,
               u.unique_uid AS sender_uid, u.avatar_color AS sender_avatar_color
        FROM messages m JOIN users u ON u.id = m.sender_id WHERE m.id = %s
        """,
        (new_id,),
    )
    payload = serialize_message(new_row)
    if sio:
        sio.emit("new_message", payload, room=f"conv_{int(target_conv_id)}")
    return jsonify({"message": payload}), 201
