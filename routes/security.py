"""Security Centre & Real-Time Access Monitoring API routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

import db
from routes import verified_required
from services.access_control import utcnow_naive

security_bp = Blueprint("security", __name__, url_prefix="/api/security")


@security_bp.route("/overview", methods=["GET"])
@verified_required
def security_overview(user):
    uid = user["id"]
    now = utcnow_naive()

    summary = db.query_one(
        """
        SELECT
            COUNT(*) AS total_shared,
            COALESCE(SUM(CASE WHEN is_encrypted = 1 THEN 1 ELSE 0 END), 0) AS encrypted_files,
            COALESCE(SUM(CASE WHEN is_revoked = 1 THEN 1 ELSE 0 END), 0) AS revoked_files,
            COALESCE(SUM(CASE WHEN is_revoked = 0 AND expires_at IS NOT NULL AND expires_at < %s THEN 1 ELSE 0 END), 0) AS expired_files
        FROM shared_files
        WHERE sender_id = %s
        """,
        (now, uid),
    )

    log_counts = db.query_one(
        """
        SELECT
            COALESCE(SUM(CASE WHEN fal.event_type IN ('opened', 'downloaded') AND fal.access_status = 'granted' THEN 1 ELSE 0 END), 0) AS successful_accesses,
            COALESCE(SUM(CASE WHEN fal.access_status = 'denied' THEN 1 ELSE 0 END), 0) AS failed_attempts,
            COALESCE(SUM(CASE WHEN fal.event_type = 'otp_sent' THEN 1 ELSE 0 END), 0) AS otp_requests
        FROM file_access_logs fal
        JOIN shared_files sf ON sf.id = fal.file_id
        WHERE sf.sender_id = %s
        """,
        (uid,),
    )

    pending_row = db.query_one(
        """
        SELECT COUNT(*) AS pending_files
        FROM shared_files sf
        WHERE sf.sender_id = %s
          AND sf.is_revoked = 0
          AND (sf.expires_at IS NULL OR sf.expires_at >= %s)
          AND NOT EXISTS (
              SELECT 1 FROM file_access_logs fal
              WHERE fal.file_id = sf.id AND fal.event_type IN ('opened', 'downloaded') AND fal.access_status = 'granted'
          )
        """,
        (uid, now),
    )

    recent_logs = db.query_all(
        """
        SELECT fal.*, u.username AS recipient_username, u.unique_uid AS recipient_uid,
               u.display_name AS recipient_display_name,
               sf.original_filename, sf.file_ref, sf.sharing_mode, sf.is_revoked, sf.expires_at
        FROM file_access_logs fal
        JOIN shared_files sf ON sf.id = fal.file_id
        JOIN users u ON u.id = fal.recipient_id
        WHERE sf.sender_id = %s
        ORDER BY fal.id DESC LIMIT 40
        """,
        (uid,),
    )
    for item in recent_logs:
        for k in ("created_at", "session_start", "session_end", "expires_at"):
            if item.get(k):
                item[k] = item[k].isoformat()
        for k in ("gps_lat", "gps_lng"):
            if item.get(k) is not None:
                item[k] = float(item[k])

    alerts = db.query_all(
        """
        SELECT sa.*, u.username AS actor_username, u.unique_uid AS actor_uid,
               sf.original_filename, sf.file_ref
        FROM security_alerts sa
        LEFT JOIN users u ON u.id = sa.actor_id
        LEFT JOIN shared_files sf ON sf.id = sa.file_id
        WHERE sa.user_id = %s
        ORDER BY sa.id DESC LIMIT 30
        """,
        (uid,),
    )
    for a in alerts:
        if a.get("created_at"):
            a["created_at"] = a["created_at"].isoformat()

    # Daily activity breakdown (last 7 days) from real logs
    activity_series = db.query_all(
        """
        SELECT DATE(fal.created_at) AS day,
               SUM(CASE WHEN fal.access_status = 'granted' THEN 1 ELSE 0 END) AS granted_cnt,
               SUM(CASE WHEN fal.access_status = 'denied' THEN 1 ELSE 0 END) AS denied_cnt
        FROM file_access_logs fal
        JOIN shared_files sf ON sf.id = fal.file_id
        WHERE sf.sender_id = %s AND fal.created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY DATE(fal.created_at)
        ORDER BY day ASC
        """,
        (uid,),
    )
    for s in activity_series:
        if s.get("day"):
            s["day"] = s["day"].isoformat()
        s["granted_cnt"] = int(s["granted_cnt"] or 0)
        s["denied_cnt"] = int(s["denied_cnt"] or 0)

    return jsonify({
        "metrics": {
            "total_shared": int((summary or {}).get("total_shared") or 0),
            "encrypted_files": int((summary or {}).get("encrypted_files") or 0),
            "revoked_files": int((summary or {}).get("revoked_files") or 0),
            "expired_files": int((summary or {}).get("expired_files") or 0),
            "pending_files": int((pending_row or {}).get("pending_files") or 0),
            "successful_accesses": int((log_counts or {}).get("successful_accesses") or 0),
            "failed_attempts": int((log_counts or {}).get("failed_attempts") or 0),
            "otp_requests": int((log_counts or {}).get("otp_requests") or 0),
        },
        "recent_logs": recent_logs,
        "alerts": alerts,
        "activity_series": activity_series,
    })


@security_bp.route("/files", methods=["GET"])
@verified_required
def list_monitored_files(user):
    status_filter = (request.args.get("filter") or "all").strip().lower()
    now = utcnow_naive()

    files = db.query_all(
        """
        SELECT sf.*,
               (SELECT COUNT(*) FROM file_access_logs fal WHERE fal.file_id = sf.id AND fal.event_type IN ('opened','downloaded') AND fal.access_status = 'granted') AS open_events,
               (SELECT COUNT(*) FROM file_access_logs fal WHERE fal.file_id = sf.id AND fal.access_status = 'denied') AS denied_events,
               (SELECT MAX(fal.created_at) FROM file_access_logs fal WHERE fal.file_id = sf.id) AS last_activity_at
        FROM shared_files sf
        WHERE sf.sender_id = %s
        ORDER BY sf.id DESC LIMIT 100
        """,
        (user["id"],),
    )

    items = []
    for f in files:
        if f["is_revoked"]:
            status = "revoked"
        elif f["expires_at"] and now > f["expires_at"]:
            status = "expired"
        elif f["available_from"] and now < f["available_from"]:
            status = "scheduled"
        elif int(f["open_events"] or 0) > 0:
            status = "opened"
        else:
            status = "pending"

        if status_filter != "all":
            if status_filter == "denied" and int(f["denied_events"] or 0) == 0:
                continue
            elif status_filter != "denied" and status != status_filter:
                continue

        items.append({
            "id": f["id"],
            "file_ref": f["file_ref"],
            "original_filename": f["original_filename"],
            "sharing_mode": f["sharing_mode"],
            "is_encrypted": bool(f["is_encrypted"]),
            "requires_otp": bool(f["requires_otp"]),
            "watermark_enabled": bool(f["watermark_enabled"]),
            "allow_forwarding": bool(f["allow_forwarding"]),
            "available_from": f["available_from"].isoformat() if f.get("available_from") else None,
            "expires_at": f["expires_at"].isoformat() if f.get("expires_at") else None,
            "is_revoked": bool(f["is_revoked"]),
            "status": status,
            "open_events": int(f["open_events"] or 0),
            "denied_events": int(f["denied_events"] or 0),
            "last_activity_at": f["last_activity_at"].isoformat() if f.get("last_activity_at") else None,
            "created_at": f["created_at"].isoformat() if f.get("created_at") else None,
        })

    return jsonify({"files": items})


@security_bp.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
@verified_required
def resolve_alert(user, alert_id):
    alert = db.query_one("SELECT id, user_id FROM security_alerts WHERE id = %s", (alert_id,))
    if not alert or alert["user_id"] != user["id"]:
        return jsonify({"error": "Alert not found."}), 404
    db.execute("UPDATE security_alerts SET is_resolved = 1 WHERE id = %s", (alert_id,))
    return jsonify({"message": "Alert marked resolved."})
