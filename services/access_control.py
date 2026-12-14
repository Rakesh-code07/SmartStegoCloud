"""Centralized backend access control, policy evaluation, and monitoring logs."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from flask import Request

import db


def utcnow_naive() -> datetime:
    """Return current local/server naive datetime matching MySQL DATETIME storage."""
    return datetime.now().replace(microsecond=0)


def approx_location_from_ip(ip_addr: str | None) -> str:
    if not ip_addr:
        return "IP Unknown"
    try:
        ip_obj = ipaddress.ip_address(ip_addr.split(",")[0].strip())
        if ip_obj.is_loopback or ip_obj.is_private:
            return "Local / Private Network (IP-based only, not GPS)"
        return f"Public IP {ip_obj} (Approximate IP lookup offline)"
    except ValueError:
        return f"IP {ip_addr[:48]}"


def extract_client_meta(req: Request) -> tuple[str, str, str]:
    forwarded = req.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    ip_addr = forwarded or (req.remote_addr or "127.0.0.1")
    user_agent = (req.headers.get("User-Agent") or "Unknown")[:255]
    return ip_addr[:64], approx_location_from_ip(ip_addr), user_agent


def create_security_alert(
    user_id: int,
    alert_type: str,
    severity: str,
    title: str,
    message: str,
    actor_id: int | None = None,
    file_id: int | None = None,
    socketio=None,
) -> dict[str, Any]:
    alert_id = db.execute(
        """
        INSERT INTO security_alerts (user_id, actor_id, file_id, alert_type, severity, title, message)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (user_id, actor_id, file_id, alert_type, severity, title[:160], message),
    )
    row = db.query_one(
        """
        SELECT sa.*, u.username AS actor_username, u.unique_uid AS actor_uid, sf.original_filename, sf.file_ref
        FROM security_alerts sa
        LEFT JOIN users u ON u.id = sa.actor_id
        LEFT JOIN shared_files sf ON sf.id = sa.file_id
        WHERE sa.id = %s
        """,
        (alert_id,),
    )
    if row and row.get("created_at"):
        row["created_at"] = row["created_at"].isoformat()
    if socketio is not None and row is not None:
        socketio.emit("security_alert", row, room=f"user_{user_id}")
    return row or {"id": alert_id, "title": title, "message": message}


def log_access_event(
    file_row: dict[str, Any],
    recipient_id: int,
    event_type: str,
    access_status: str,
    req: Request | None = None,
    watermark_ref: str | None = None,
    gps_lat: float | None = None,
    gps_lng: float | None = None,
    gps_accuracy: float | None = None,
    location_consent: str = "not_asked",
    details: str = "",
    session_start: datetime | None = None,
    session_end: datetime | None = None,
    increment_open_count: bool = False,
    socketio=None,
) -> dict[str, Any]:
    ip_addr, approx_ip, user_agent = (
        extract_client_meta(req) if req is not None else ("127.0.0.1", "Server", "Internal")
    )

    prev_opens_row = db.query_one(
        "SELECT COALESCE(MAX(open_count), 0) AS max_opens FROM file_access_logs WHERE file_id = %s AND recipient_id = %s",
        (file_row["id"], recipient_id),
    )
    open_count = int((prev_opens_row or {}).get("max_opens") or 0)
    if increment_open_count:
        open_count += 1

    # Never store coordinates unless explicit consent was granted
    if location_consent != "granted":
        gps_lat = None
        gps_lng = None
        gps_accuracy = None

    log_id = db.execute(
        """
        INSERT INTO file_access_logs (
            file_id, recipient_id, event_type, access_status, open_count,
            session_start, session_end, watermark_ref,
            gps_lat, gps_lng, gps_accuracy, location_consent,
            ip_address, approx_ip_location, user_agent, details
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            file_row["id"],
            recipient_id,
            event_type,
            access_status,
            open_count,
            session_start,
            session_end,
            watermark_ref,
            gps_lat,
            gps_lng,
            gps_accuracy,
            location_consent,
            ip_addr,
            approx_ip,
            user_agent,
            details[:500] if details else None,
        ),
    )

    event_row = db.query_one(
        """
        SELECT fal.*, u.username AS recipient_username, u.unique_uid AS recipient_uid,
               u.display_name AS recipient_display_name,
               sf.original_filename, sf.file_ref, sf.sharing_mode, sf.is_revoked, sf.expires_at
        FROM file_access_logs fal
        JOIN users u ON u.id = fal.recipient_id
        JOIN shared_files sf ON sf.id = fal.file_id
        WHERE fal.id = %s
        """,
        (log_id,),
    )
    if event_row:
        for dt_key in ("session_start", "session_end", "created_at", "expires_at"):
            if event_row.get(dt_key):
                event_row[dt_key] = event_row[dt_key].isoformat()
        for dec_key in ("gps_lat", "gps_lng"):
            if event_row.get(dec_key) is not None:
                event_row[dec_key] = float(event_row[dec_key])

    if socketio is not None and event_row is not None:
        socketio.emit("file_access_event", event_row, room=f"user_{file_row['sender_id']}")

    return event_row or {"id": log_id}


def evaluate_file_access(file_id: int, user_id: int) -> dict[str, Any]:
    """Evaluate authorization, schedule, expiry, revocation, and OTP state for a file."""
    file_row = db.query_one("SELECT * FROM shared_files WHERE id = %s", (file_id,))
    if not file_row:
        return {"allowed": False, "code": 404, "reason": "not_found", "message": "File not found."}

    is_sender = file_row["sender_id"] == user_id
    perm = db.query_one(
        "SELECT * FROM file_permissions WHERE file_id = %s AND recipient_id = %s",
        (file_id, user_id),
    )
    if not is_sender and not perm:
        return {
            "allowed": False,
            "code": 403,
            "reason": "unauthorized",
            "event_type": "denied",
            "message": "Access denied: you are not an authorized recipient of this file.",
            "file": file_row,
        }

    now = utcnow_naive()
    if file_row["is_revoked"]:
        return {
            "allowed": False,
            "code": 403,
            "reason": "revoked",
            "event_type": "revoked_blocked",
            "message": "Access denied: the sender has revoked access to this file.",
            "file": file_row,
            "permission": perm,
            "is_sender": is_sender,
        }

    if file_row["available_from"] and now < file_row["available_from"]:
        return {
            "allowed": False,
            "code": 403,
            "reason": "scheduled",
            "event_type": "scheduled_blocked",
            "message": f"File is scheduled for release on {file_row['available_from'].strftime('%Y-%m-%d %H:%M')}.",
            "file": file_row,
            "permission": perm,
            "is_sender": is_sender,
        }

    if file_row["expires_at"] and now > file_row["expires_at"]:
        return {
            "allowed": False,
            "code": 410,
            "reason": "expired",
            "event_type": "expired_blocked",
            "message": f"Access denied: this file expired on {file_row['expires_at'].strftime('%Y-%m-%d %H:%M')}.",
            "file": file_row,
            "permission": perm,
            "is_sender": is_sender,
        }

    if not is_sender and perm and not perm["can_view"]:
        return {
            "allowed": False,
            "code": 403,
            "reason": "permission_disabled",
            "event_type": "denied",
            "message": "Access denied: view permission is disabled for your account.",
            "file": file_row,
            "permission": perm,
            "is_sender": False,
        }

    otp_required_now = False
    if not is_sender and file_row["requires_otp"]:
        verified_until = perm.get("otp_verified_until") if perm else None
        if not verified_until or now > verified_until:
            otp_required_now = True

    return {
        "allowed": not otp_required_now,
        "otp_required": otp_required_now,
        "code": 403 if otp_required_now else 200,
        "reason": "otp_required" if otp_required_now else "ok",
        "message": "Email OTP verification is required before opening this confidential file."
        if otp_required_now
        else "Authorized",
        "file": file_row,
        "permission": perm,
        "is_sender": is_sender,
    }
