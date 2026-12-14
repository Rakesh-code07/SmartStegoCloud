"""Secure file sharing, AES-256-GCM encryption, OTP unlock, watermarking, expiry, and revocation."""

from __future__ import annotations

import hashlib
import io
import mimetypes
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request, send_file
from werkzeug.utils import secure_filename

import db
from config import Config
from routes import verified_required
from routes.chat import serialize_message
from services.access_control import (
    create_security_alert,
    evaluate_file_access,
    log_access_event,
    utcnow_naive,
)
from services.crypto_service import (
    decrypt_bytes_aes_gcm,
    encrypt_bytes_aes_gcm,
    encrypt_text_aes_gcm,
    generate_file_dek,
    generate_otp,
    hash_secret_value,
    unwrap_dek,
    verify_secret_hash,
    wrap_dek,
)
from services.email_service import send_otp_email
from services.watermark_service import apply_dynamic_watermark

files_bp = Blueprint("files", __name__, url_prefix="/api/files")

MAX_SHARE_BYTES = 25 * 1024 * 1024  # 25 MB


def _get_socketio():
    return current_app.extensions.get("socketio")


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    cleaned = raw.strip().replace("Z", "")
    # Support YYYY-MM-DDTHH:MM or full ISO
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=None, microsecond=0)


def _file_status_label(row: dict[str, Any]) -> str:
    now = utcnow_naive()
    if row["is_revoked"]:
        return "revoked"
    if row["expires_at"] and now > row["expires_at"]:
        return "expired"
    if row["available_from"] and now < row["available_from"]:
        return "scheduled"
    return "active"


@files_bp.route("/share", methods=["POST"])
@verified_required
def share_file(user):
    conv_id_raw = request.form.get("conversation_id")
    if not conv_id_raw or not conv_id_raw.isdigit():
        return jsonify({"error": "Valid conversation_id is required."}), 400
    conv_id = int(conv_id_raw)

    member = db.query_one(
        "SELECT id FROM conversation_members WHERE conversation_id = %s AND user_id = %s",
        (conv_id, user["id"]),
    )
    if not member:
        return jsonify({"error": "Access denied to this conversation."}), 403

    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please attach a file to share."}), 400

    orig_name = secure_filename(uploaded.filename) or "shared_file"
    ext = orig_name.rsplit(".", 1)[-1].lower() if "." in orig_name else ""
    if ext not in Config.ALLOWED_SHARE_EXTENSIONS:
        return jsonify({
            "error": f"Unsupported file type '.{ext}'. Allowed: PDF, Word, Excel, TXT, JPG, PNG, Audio, Video."
        }), 400

    raw_bytes = uploaded.read()
    if not raw_bytes:
        return jsonify({"error": "Uploaded file is empty."}), 400
    if len(raw_bytes) > MAX_SHARE_BYTES:
        return jsonify({"error": "File exceeds the 25 MB limit."}), 413

    sharing_mode = (request.form.get("sharing_mode") or "confidential").strip().lower()
    if sharing_mode not in {"confidential", "normal"}:
        sharing_mode = "confidential"

    caption = (request.form.get("caption") or "").strip()

    try:
        available_from = _parse_iso_dt(request.form.get("available_from"))
        expires_at = _parse_iso_dt(request.form.get("expires_at"))
    except ValueError:
        return jsonify({"error": "Invalid date/time format for schedule or expiry."}), 400

    if available_from and expires_at and expires_at <= available_from:
        return jsonify({"error": "Expiry time must be after the scheduled release time."}), 400

    Config.ensure_directories()
    file_ref = f"FILE-{secrets.token_hex(4).upper()}"
    stored_name = f"{secrets.token_hex(16)}.bin"
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    mime_type = uploaded.mimetype or mimetypes.guess_type(orig_name)[0] or "application/octet-stream"

    if sharing_mode == "confidential":
        dek = generate_file_dek()
        ct, nonce, tag = encrypt_bytes_aes_gcm(raw_bytes, key=dek, aad=file_ref.encode("utf-8"))
        wrapped_dek = wrap_dek(dek)
        (Config.ENCRYPTED_FILES_DIR / stored_name).write_bytes(ct)
        is_encrypted = 1
        nonce_hex = nonce.hex()
        tag_hex = tag.hex()
        requires_otp = 1 if request.form.get("requires_otp", "true").lower() != "false" else 0
        watermark_enabled = 1 if request.form.get("watermark_enabled", "true").lower() != "false" else 0
        allow_forwarding = 0
    else:
        (Config.ENCRYPTED_FILES_DIR / stored_name).write_bytes(raw_bytes)
        is_encrypted = 0
        wrapped_dek = None
        nonce_hex = None
        tag_hex = None
        requires_otp = 0
        watermark_enabled = 0
        allow_forwarding = 1

    file_id = db.execute(
        """
        INSERT INTO shared_files (
            file_ref, sender_id, conversation_id, original_filename, stored_filename,
            mime_type, file_size, sha256_hash, sharing_mode, is_encrypted,
            encrypted_dek, file_nonce, file_tag, requires_otp, watermark_enabled,
            allow_forwarding, available_from, expires_at
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            file_ref,
            user["id"],
            conv_id,
            orig_name,
            stored_name,
            mime_type[:120],
            len(raw_bytes),
            sha256_hex,
            sharing_mode,
            is_encrypted,
            wrapped_dek,
            nonce_hex,
            tag_hex,
            requires_otp,
            watermark_enabled,
            allow_forwarding,
            available_from,
            expires_at,
        ),
    )

    # Grant permissions to other conversation members
    members = db.query_all(
        "SELECT user_id FROM conversation_members WHERE conversation_id = %s AND user_id != %s",
        (conv_id, user["id"]),
    )
    for m in members:
        db.execute(
            """
            INSERT INTO file_permissions (file_id, recipient_id, can_view, can_download, granted_by)
            VALUES (%s, %s, 1, 1, %s)
            """,
            (file_id, m["user_id"], user["id"]),
        )

    msg_text = caption or f"Shared file: {orig_name}"
    if sharing_mode == "confidential":
        ct_b64, m_nonce, m_tag = encrypt_text_aes_gcm(msg_text, aad=f"conv:{conv_id}")
        msg_plain = None
    else:
        ct_b64 = m_nonce = m_tag = None
        msg_plain = msg_text

    msg_id = db.execute(
        """
        INSERT INTO messages (
            conversation_id, sender_id, message_type, sharing_mode,
            content_plain, content_encrypted, nonce, auth_tag, file_id,
            is_delivered, delivered_at, allow_forwarding
        )
        VALUES (%s, %s, 'file', %s, %s, %s, %s, %s, %s, 1, NOW(), %s)
        """,
        (conv_id, user["id"], sharing_mode, msg_plain, ct_b64, m_nonce, m_tag, file_id, allow_forwarding),
    )
    db.execute("UPDATE conversations SET updated_at = NOW() WHERE id = %s", (conv_id,))

    row = db.query_one(
        """
        SELECT m.*, u.username AS sender_username, u.display_name AS sender_display_name,
               u.unique_uid AS sender_uid, u.avatar_color AS sender_avatar_color
        FROM messages m JOIN users u ON u.id = m.sender_id WHERE m.id = %s
        """,
        (msg_id,),
    )
    payload = serialize_message(row)

    sio = _get_socketio()
    if sio:
        sio.emit("new_message", payload, room=f"conv_{conv_id}")
        all_members = db.query_all("SELECT user_id FROM conversation_members WHERE conversation_id = %s", (conv_id,))
        for m in all_members:
            sio.emit("conversation_updated", {"conversation_id": conv_id}, room=f"user_{m['user_id']}")

    return jsonify({"message": payload, "file_id": file_id, "file_ref": file_ref}), 201


@files_bp.route("/<int:file_id>/request-otp", methods=["POST"])
@verified_required
def request_file_otp(user, file_id):
    eval_res = evaluate_file_access(file_id, user["id"])
    file_row = eval_res.get("file")
    sio = _get_socketio()

    if not eval_res["allowed"] and eval_res["reason"] != "otp_required":
        if file_row:
            log_access_event(
                file_row,
                recipient_id=user["id"],
                event_type=eval_res.get("event_type", "denied"),
                access_status="denied",
                req=request,
                details=eval_res["message"],
                socketio=sio,
            )
            if file_row["sender_id"] != user["id"]:
                create_security_alert(
                    user_id=file_row["sender_id"],
                    actor_id=user["id"],
                    file_id=file_id,
                    alert_type=eval_res["reason"],
                    severity="warning",
                    title="Blocked Confidential File Access",
                    message=f"@{user['username']} ({user['unique_uid']}) tried to unlock {file_row['original_filename']}: {eval_res['message']}",
                    socketio=sio,
                )
        return jsonify({"error": eval_res["message"], "reason": eval_res["reason"]}), eval_res["code"]

    if eval_res.get("is_sender") or not file_row["requires_otp"]:
        return jsonify({"otp_required": False, "message": "No OTP required for this request."})

    # Resend rate limiting
    last_ev = db.query_one(
        """
        SELECT last_sent_at FROM email_verifications
        WHERE user_id = %s AND purpose = 'file_otp' AND file_id = %s
        ORDER BY id DESC LIMIT 1
        """,
        (user["id"], file_id),
    )
    if last_ev and last_ev["last_sent_at"]:
        elapsed = (datetime.now() - last_ev["last_sent_at"]).total_seconds()
        if elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
            wait_s = int(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)
            return jsonify({"error": f"Please wait {wait_s}s before requesting another OTP."}), 429

    db.execute(
        """
        UPDATE email_verifications
        SET consumed_at = NOW()
        WHERE user_id = %s AND purpose = 'file_otp' AND file_id = %s AND consumed_at IS NULL
        """,
        (user["id"], file_id),
    )

    otp_code = generate_otp(6)
    otp_hash = hash_secret_value(otp_code, salt=f"{user['id']}:file_otp:{file_id}")
    expires_at = (datetime.now() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).replace(microsecond=0)

    db.execute(
        """
        INSERT INTO email_verifications (user_id, email, purpose, file_id, otp_hash, expires_at)
        VALUES (%s, %s, 'file_otp', %s, %s, %s)
        """,
        (user["id"], user["email"], file_id, otp_hash, expires_at),
    )

    email_res = send_otp_email(
        user["email"],
        user["display_name"],
        otp_code,
        purpose_label=f"Confidential File Unlock ({file_row['original_filename']})",
        extra_note=f"File Reference: {file_row['file_ref']}\n",
    )

    log_access_event(
        file_row,
        recipient_id=user["id"],
        event_type="otp_sent",
        access_status="pending",
        req=request,
        details=f"OTP dispatched to receiver's verified email.",
        socketio=sio,
    )

    resp: dict[str, Any] = {
        "message": "Verification OTP sent to your registered email.",
        "email_sent": email_res["sent"],
        "email_detail": email_res["detail"],
        "cooldown_seconds": Config.OTP_RESEND_COOLDOWN_SECONDS,
    }
    if email_res.get("dev_fallback"):
        resp["dev_otp"] = email_res["dev_otp"]
        resp["dev_fallback"] = True
    return jsonify(resp)


@files_bp.route("/<int:file_id>/verify-otp", methods=["POST"])
@verified_required
def verify_file_otp(user, file_id):
    eval_res = evaluate_file_access(file_id, user["id"])
    file_row = eval_res.get("file")
    sio = _get_socketio()

    if not eval_res["allowed"] and eval_res["reason"] != "otp_required":
        return jsonify({"error": eval_res["message"]}), eval_res["code"]

    data = request.get_json(silent=True) or {}
    otp = (data.get("otp") or "").strip()
    consent = (data.get("location_consent") or "denied").strip().lower()
    if consent not in {"granted", "denied", "not_asked"}:
        consent = "denied"

    gps_lat = gps_lng = gps_accuracy = None
    if consent == "granted":
        try:
            lat = float(data.get("gps_lat"))
            lng = float(data.get("gps_lng"))
            if -90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0:
                gps_lat = round(lat, 7)
                gps_lng = round(lng, 7)
                gps_accuracy = float(data.get("gps_accuracy")) if data.get("gps_accuracy") is not None else None
            else:
                consent = "denied"
        except (TypeError, ValueError):
            consent = "denied"

    if not otp:
        return jsonify({"error": "OTP code is required."}), 400

    ev = db.query_one(
        """
        SELECT * FROM email_verifications
        WHERE user_id = %s AND purpose = 'file_otp' AND file_id = %s AND consumed_at IS NULL
        ORDER BY id DESC LIMIT 1
        """,
        (user["id"], file_id),
    )
    if not ev:
        return jsonify({"error": "No active OTP found. Please request an OTP first."}), 400

    if datetime.now() > ev["expires_at"]:
        return jsonify({"error": "OTP has expired. Please request a new code."}), 400

    if ev["attempts"] >= Config.OTP_MAX_ATTEMPTS:
        return jsonify({"error": "Maximum OTP attempts reached. Request a new OTP."}), 429

    if not verify_secret_hash(otp, ev["otp_hash"], salt=f"{user['id']}:file_otp:{file_id}"):
        db.execute("UPDATE email_verifications SET attempts = attempts + 1 WHERE id = %s", (ev["id"],))
        log_access_event(
            file_row,
            recipient_id=user["id"],
            event_type="otp_failed",
            access_status="denied",
            req=request,
            location_consent=consent,
            gps_lat=gps_lat,
            gps_lng=gps_lng,
            gps_accuracy=gps_accuracy,
            details="Invalid file unlock OTP submitted.",
            socketio=sio,
        )
        create_security_alert(
            user_id=file_row["sender_id"],
            actor_id=user["id"],
            file_id=file_id,
            alert_type="otp_failed",
            severity="warning",
            title="Failed OTP Verification Attempt",
            message=f"@{user['username']} ({user['unique_uid']}) entered an incorrect OTP for {file_row['original_filename']}.",
            socketio=sio,
        )
        return jsonify({"error": "Invalid OTP code."}), 400

    # Single-use consumption
    db.execute("UPDATE email_verifications SET consumed_at = NOW() WHERE id = %s", (ev["id"],))
    verified_until = (utcnow_naive() + timedelta(minutes=Config.FILE_OTP_SESSION_MINUTES))
    db.execute(
        "UPDATE file_permissions SET otp_verified_until = %s WHERE file_id = %s AND recipient_id = %s",
        (verified_until, file_id, user["id"]),
    )

    log_access_event(
        file_row,
        recipient_id=user["id"],
        event_type="otp_verified",
        access_status="granted",
        req=request,
        location_consent=consent,
        gps_lat=gps_lat,
        gps_lng=gps_lng,
        gps_accuracy=gps_accuracy,
        details="Email OTP verified successfully.",
        socketio=sio,
    )

    return jsonify({
        "verified": True,
        "verified_until": verified_until.isoformat(),
        "location_recorded": consent == "granted" and gps_lat is not None,
    })


@files_bp.route("/<int:file_id>/access", methods=["GET"])
@verified_required
def access_file(user, file_id):
    mode = (request.args.get("mode") or "preview").strip().lower()
    if mode not in {"preview", "download"}:
        mode = "preview"

    eval_res = evaluate_file_access(file_id, user["id"])
    file_row = eval_res.get("file")
    sio = _get_socketio()

    if not eval_res["allowed"]:
        if file_row and eval_res["reason"] != "otp_required":
            log_access_event(
                file_row,
                recipient_id=user["id"],
                event_type=eval_res.get("event_type", "denied"),
                access_status="denied",
                req=request,
                details=eval_res["message"],
                socketio=sio,
            )
            if file_row["sender_id"] != user["id"]:
                create_security_alert(
                    user_id=file_row["sender_id"],
                    actor_id=user["id"],
                    file_id=file_id,
                    alert_type=eval_res["reason"],
                    severity="critical" if eval_res["reason"] in {"unauthorized", "revoked"} else "warning",
                    title="Unauthorized / Blocked File Access",
                    message=f"@{user['username']} ({user['unique_uid']}) blocked from {file_row['original_filename']}: {eval_res['message']}",
                    socketio=sio,
                )
        return jsonify({
            "error": eval_res["message"],
            "reason": eval_res["reason"],
            "otp_required": eval_res.get("otp_required", False),
        }), eval_res["code"]

    stored_path = Config.ENCRYPTED_FILES_DIR / file_row["stored_filename"]
    if not stored_path.exists():
        return jsonify({"error": "Encrypted file payload is missing from storage."}), 404

    stored_bytes = stored_path.read_bytes()
    if file_row["is_encrypted"]:
        dek = unwrap_dek(file_row["encrypted_dek"])
        nonce = bytes.fromhex(file_row["file_nonce"])
        tag = bytes.fromhex(file_row["file_tag"])
        raw_bytes = decrypt_bytes_aes_gcm(
            stored_bytes, nonce, tag, key=dek, aad=file_row["file_ref"].encode("utf-8")
        )
    else:
        raw_bytes = stored_bytes

    watermark_ref = None
    out_bytes = raw_bytes
    if file_row["watermark_enabled"] and not eval_res["is_sender"]:
        wm = apply_dynamic_watermark(
            raw_bytes,
            file_row["original_filename"],
            file_id=file_row["id"],
            file_ref=file_row["file_ref"],
            recipient=user,
        )
        out_bytes = wm["bytes"]
        watermark_ref = wm["watermark_ref"]

    # Retrieve latest consented GPS coordinates from otp_verified or optional query args
    gps_lat = gps_lng = gps_accuracy = None
    consent = "not_asked"
    if not eval_res["is_sender"]:
        last_loc = db.query_one(
            """
            SELECT gps_lat, gps_lng, gps_accuracy, location_consent
            FROM file_access_logs
            WHERE file_id = %s AND recipient_id = %s AND event_type = 'otp_verified'
            ORDER BY id DESC LIMIT 1
            """,
            (file_id, user["id"]),
        )
        if last_loc:
            consent = last_loc["location_consent"]
            if consent == "granted" and last_loc["gps_lat"] is not None:
                gps_lat = float(last_loc["gps_lat"])
                gps_lng = float(last_loc["gps_lng"])
                gps_accuracy = last_loc["gps_accuracy"]

        event_type = "downloaded" if mode == "download" else "opened"
        log_access_event(
            file_row,
            recipient_id=user["id"],
            event_type=event_type,
            access_status="granted",
            req=request,
            watermark_ref=watermark_ref,
            gps_lat=gps_lat,
            gps_lng=gps_lng,
            gps_accuracy=gps_accuracy,
            location_consent=consent,
            session_start=utcnow_naive(),
            increment_open_count=True,
            details=f"File {event_type} by @{user['username']}.",
            socketio=sio,
        )

    response = send_file(
        io.BytesIO(out_bytes),
        mimetype=file_row["mime_type"],
        as_attachment=(mode == "download"),
        download_name=file_row["original_filename"],
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    if watermark_ref:
        response.headers["X-Watermark-Ref"] = watermark_ref
    return response


@files_bp.route("/<int:file_id>/session-end", methods=["POST"])
@verified_required
def end_file_session(user, file_id):
    file_row = db.query_one("SELECT * FROM shared_files WHERE id = %s", (file_id,))
    if not file_row:
        return jsonify({"error": "File not found."}), 404

    latest_open = db.query_one(
        """
        SELECT id FROM file_access_logs
        WHERE file_id = %s AND recipient_id = %s AND event_type IN ('opened', 'downloaded') AND session_end IS NULL
        ORDER BY id DESC LIMIT 1
        """,
        (file_id, user["id"]),
    )
    if latest_open:
        db.execute("UPDATE file_access_logs SET session_end = NOW() WHERE id = %s", (latest_open["id"],))
        sio = _get_socketio()
        if sio:
            sio.emit(
                "file_session_updated",
                {"file_id": file_id, "recipient_id": user["id"], "session_end": utcnow_naive().isoformat()},
                room=f"user_{file_row['sender_id']}",
            )
    return jsonify({"recorded": True})


@files_bp.route("/<int:file_id>/revoke", methods=["POST"])
@verified_required
def revoke_file(user, file_id):
    file_row = db.query_one("SELECT * FROM shared_files WHERE id = %s", (file_id,))
    if not file_row:
        return jsonify({"error": "File not found."}), 404
    if file_row["sender_id"] != user["id"]:
        return jsonify({"error": "Only the sender can revoke access to this file."}), 403

    db.execute("UPDATE shared_files SET is_revoked = 1, revoked_at = NOW() WHERE id = %s", (file_id,))
    sio = _get_socketio()
    if sio:
        sio.emit(
            "file_policy_updated",
            {"file_id": file_id, "is_revoked": True, "status": "revoked"},
            room=f"conv_{file_row['conversation_id']}",
        )
    return jsonify({"message": "File access revoked immediately.", "status": "revoked"})


@files_bp.route("/<int:file_id>/policy", methods=["PATCH"])
@verified_required
def update_file_policy(user, file_id):
    file_row = db.query_one("SELECT * FROM shared_files WHERE id = %s", (file_id,))
    if not file_row:
        return jsonify({"error": "File not found."}), 404
    if file_row["sender_id"] != user["id"]:
        return jsonify({"error": "Only the sender can update file policies."}), 403

    data = request.get_json(silent=True) or {}
    try:
        available_from = _parse_iso_dt(data.get("available_from")) if "available_from" in data else file_row["available_from"]
        expires_at = _parse_iso_dt(data.get("expires_at")) if "expires_at" in data else file_row["expires_at"]
    except ValueError:
        return jsonify({"error": "Invalid date/time format."}), 400

    if available_from and expires_at and expires_at <= available_from:
        return jsonify({"error": "Expiry must be after scheduled availability."}), 400

    is_revoked = int(bool(data["is_revoked"])) if "is_revoked" in data else file_row["is_revoked"]
    revoked_at = None if not is_revoked else (file_row["revoked_at"] or utcnow_naive())

    db.execute(
        """
        UPDATE shared_files
        SET available_from = %s, expires_at = %s, is_revoked = %s, revoked_at = %s
        WHERE id = %s
        """,
        (available_from, expires_at, is_revoked, revoked_at, file_id),
    )
    updated = db.query_one("SELECT * FROM shared_files WHERE id = %s", (file_id,))
    status = _file_status_label(updated)
    sio = _get_socketio()
    if sio:
        sio.emit(
            "file_policy_updated",
            {
                "file_id": file_id,
                "is_revoked": bool(updated["is_revoked"]),
                "expires_at": updated["expires_at"].isoformat() if updated["expires_at"] else None,
                "available_from": updated["available_from"].isoformat() if updated["available_from"] else None,
                "status": status,
            },
            room=f"conv_{file_row['conversation_id']}",
        )
    return jsonify({"message": "File policy updated.", "status": status})


@files_bp.route("/<int:file_id>/details", methods=["GET"])
@verified_required
def file_details(user, file_id):
    file_row = db.query_one(
        """
        SELECT sf.*, u.username AS sender_username, u.unique_uid AS sender_uid, u.display_name AS sender_display_name
        FROM shared_files sf
        JOIN users u ON u.id = sf.sender_id
        WHERE sf.id = %s
        """,
        (file_id,),
    )
    if not file_row:
        return jsonify({"error": "File not found."}), 404

    is_sender = file_row["sender_id"] == user["id"]
    perm = db.query_one(
        "SELECT * FROM file_permissions WHERE file_id = %s AND recipient_id = %s",
        (file_id, user["id"]),
    )
    if not is_sender and not perm:
        return jsonify({"error": "Access denied."}), 403

    receivers = db.query_all(
        """
        SELECT u.id, u.unique_uid, u.username, u.display_name, fp.can_view, fp.can_download, fp.otp_verified_until
        FROM file_permissions fp
        JOIN users u ON u.id = fp.recipient_id
        WHERE fp.file_id = %s
        """,
        (file_id,),
    )
    for r in receivers:
        if r.get("otp_verified_until"):
            r["otp_verified_until"] = r["otp_verified_until"].isoformat()

    if is_sender:
        logs = db.query_all(
            """
            SELECT fal.*, u.username AS recipient_username, u.unique_uid AS recipient_uid, u.display_name AS recipient_display_name
            FROM file_access_logs fal
            JOIN users u ON u.id = fal.recipient_id
            WHERE fal.file_id = %s
            ORDER BY fal.id DESC LIMIT 50
            """,
            (file_id,),
        )
        watermarks = db.query_all(
            "SELECT * FROM watermark_records WHERE file_id = %s ORDER BY id DESC LIMIT 20",
            (file_id,),
        )
        alerts = db.query_all(
            "SELECT * FROM security_alerts WHERE file_id = %s ORDER BY id DESC LIMIT 20",
            (file_id,),
        )
    else:
        logs = db.query_all(
            """
            SELECT fal.*, u.username AS recipient_username, u.unique_uid AS recipient_uid, u.display_name AS recipient_display_name
            FROM file_access_logs fal
            JOIN users u ON u.id = fal.recipient_id
            WHERE fal.file_id = %s AND fal.recipient_id = %s
            ORDER BY fal.id DESC LIMIT 20
            """,
            (file_id, user["id"]),
        )
        watermarks = db.query_all(
            "SELECT * FROM watermark_records WHERE file_id = %s AND recipient_id = %s ORDER BY id DESC LIMIT 10",
            (file_id, user["id"]),
        )
        alerts = []

    for row_list in (logs, watermarks, alerts):
        for item in row_list:
            for k in ("created_at", "session_start", "session_end"):
                if item.get(k):
                    item[k] = item[k].isoformat()
            for k in ("gps_lat", "gps_lng"):
                if item.get(k) is not None:
                    item[k] = float(item[k])

    return jsonify({
        "file": {
            "id": file_row["id"],
            "file_ref": file_row["file_ref"],
            "original_filename": file_row["original_filename"],
            "mime_type": file_row["mime_type"],
            "file_size": file_row["file_size"],
            "sha256_hash": file_row["sha256_hash"],
            "sharing_mode": file_row["sharing_mode"],
            "is_encrypted": bool(file_row["is_encrypted"]),
            "encryption_alg": "AES-256-GCM" if file_row["is_encrypted"] else "None (Normal Mode)",
            "requires_otp": bool(file_row["requires_otp"]),
            "watermark_enabled": bool(file_row["watermark_enabled"]),
            "allow_forwarding": bool(file_row["allow_forwarding"]),
            "available_from": file_row["available_from"].isoformat() if file_row.get("available_from") else None,
            "expires_at": file_row["expires_at"].isoformat() if file_row.get("expires_at") else None,
            "is_revoked": bool(file_row["is_revoked"]),
            "revoked_at": file_row["revoked_at"].isoformat() if file_row.get("revoked_at") else None,
            "status": _file_status_label(file_row),
            "is_sender": is_sender,
            "sender_username": file_row["sender_username"],
            "sender_uid": file_row["sender_uid"],
            "created_at": file_row["created_at"].isoformat() if file_row.get("created_at") else None,
        },
        "receivers": receivers if is_sender else [r for r in receivers if r["id"] == user["id"]],
        "logs": logs,
        "watermarks": watermarks,
        "alerts": alerts,
    })
