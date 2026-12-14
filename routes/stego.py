"""Image Steganography API routes (Hide, Extract, Capacity Check, History)."""

from __future__ import annotations

import secrets
from pathlib import Path

from flask import Blueprint, jsonify, request, send_file
from werkzeug.utils import secure_filename

import db
from config import Config
from routes import verified_required
from services.stego_service import (
    StegoError,
    extract_secret_from_image,
    hide_secret_in_image,
    inspect_cover_capacity,
)

stego_bp = Blueprint("stego", __name__, url_prefix="/api/stego")

MAX_STEGO_IMAGE_BYTES = 18 * 1024 * 1024


@stego_bp.route("/capacity", methods=["POST"])
@verified_required
def check_capacity(user):
    cover = request.files.get("cover_image")
    if not cover or not cover.filename:
        return jsonify({"error": "Please select a cover image."}), 400
    raw = cover.read()
    try:
        info = inspect_cover_capacity(raw)
        return jsonify(info)
    except StegoError as exc:
        return jsonify({"error": str(exc)}), 400


@stego_bp.route("/hide", methods=["POST"])
@verified_required
def stego_hide(user):
    cover = request.files.get("cover_image")
    if not cover or not cover.filename:
        return jsonify({"error": "Cover image is required."}), 400

    cover_bytes = cover.read()
    if len(cover_bytes) > MAX_STEGO_IMAGE_BYTES:
        return jsonify({"error": "Cover image exceeds 18 MB limit."}), 413

    secret_text = (request.form.get("secret_text") or "").strip()
    password = request.form.get("password") or ""

    attachment = request.files.get("attachment")
    att_name = att_mime = att_bytes = None
    if attachment and attachment.filename:
        att_name = secure_filename(attachment.filename)
        att_mime = attachment.mimetype or "application/octet-stream"
        att_bytes = attachment.read()

    cover_name = secure_filename(cover.filename) or "cover.png"

    try:
        res = hide_secret_in_image(
            cover_bytes=cover_bytes,
            password=password,
            secret_text=secret_text,
            attached_filename=att_name,
            attached_mime=att_mime,
            attached_bytes=att_bytes,
        )
    except StegoError as exc:
        db.execute(
            """
            INSERT INTO steganography_records (
                user_id, operation, cover_filename, payload_type, attached_filename,
                status, error_message
            )
            VALUES (%s, 'hide', %s, %s, %s, 'failed', %s)
            """,
            (
                user["id"],
                cover_name,
                "text_and_file" if (secret_text and att_bytes) else ("file" if att_bytes else "text"),
                att_name,
                str(exc)[:500],
            ),
        )
        return jsonify({"error": str(exc)}), 400

    Config.ensure_directories()
    stem = Path(cover_name).stem[:32]
    stego_filename = f"stego_{user['id']}_{stem}_{secrets.token_hex(6)}.png"
    (Config.STEGO_DIR / stego_filename).write_bytes(res["stego_png_bytes"])

    db.execute(
        """
        INSERT INTO steganography_records (
            user_id, operation, cover_filename, stego_filename, payload_type,
            attached_filename, payload_bytes, capacity_bytes, status
        )
        VALUES (%s, 'hide', %s, %s, %s, %s, %s, %s, 'success')
        """,
        (
            user["id"],
            cover_name,
            stego_filename,
            res["payload_type"],
            att_name,
            res["payload_bytes"],
            res["capacity_bytes"],
        ),
    )

    return jsonify({
        "message": "Secret payload encrypted with AES-256-GCM and embedded into stego image.",
        "stego_filename": stego_filename,
        "download_url": f"/api/stego/download/{stego_filename}",
        "width": res["width"],
        "height": res["height"],
        "payload_bytes": res["payload_bytes"],
        "capacity_bytes": res["capacity_bytes"],
    }), 201


@stego_bp.route("/extract", methods=["POST"])
@verified_required
def stego_extract(user):
    stego_file = request.files.get("stego_image")
    if not stego_file or not stego_file.filename:
        return jsonify({"error": "Stego image is required."}), 400

    password = request.form.get("password") or ""
    stego_name = secure_filename(stego_file.filename) or "stego.png"
    stego_bytes = stego_file.read()

    try:
        res = extract_secret_from_image(stego_bytes, password=password)
    except StegoError as exc:
        db.execute(
            """
            INSERT INTO steganography_records (
                user_id, operation, stego_filename, status, error_message
            )
            VALUES (%s, 'extract', %s, 'failed', %s)
            """,
            (user["id"], stego_name, str(exc)[:500]),
        )
        return jsonify({"error": str(exc)}), 400

    extracted_download_url = None
    if res.get("file_bytes") and res.get("file_name"):
        Config.ensure_directories()
        token = f"ext_{user['id']}_{secrets.token_hex(8)}_{secure_filename(res['file_name'])}"
        (Config.STEGO_EXTRACTED_DIR / token).write_bytes(res["file_bytes"])
        extracted_download_url = f"/api/stego/extracted/{token}"

    payload_type = (
        "text_and_file"
        if (res["secret_text"] and res.get("file_name"))
        else ("file" if res.get("file_name") else "text")
    )

    db.execute(
        """
        INSERT INTO steganography_records (
            user_id, operation, stego_filename, payload_type, attached_filename,
            payload_bytes, capacity_bytes, status
        )
        VALUES (%s, 'extract', %s, %s, %s, %s, %s, 'success')
        """,
        (
            user["id"],
            stego_name,
            payload_type,
            res.get("file_name"),
            res["payload_bytes"],
            res["capacity_bytes"],
        ),
    )

    return jsonify({
        "message": "Hidden payload extracted and decrypted successfully.",
        "secret_text": res["secret_text"],
        "attached_filename": res.get("file_name"),
        "attached_download_url": extracted_download_url,
        "payload_bytes": res["payload_bytes"],
        "capacity_bytes": res["capacity_bytes"],
    })


@stego_bp.route("/download/<path:filename>", methods=["GET"])
@verified_required
def download_stego(user, filename):
    safe_name = Path(filename).name
    if not safe_name.startswith(f"stego_{user['id']}_"):
        return jsonify({"error": "Access denied to this stego image."}), 403
    target = Config.STEGO_DIR / safe_name
    if not target.exists():
        return jsonify({"error": "Stego image not found."}), 404
    return send_file(str(target), mimetype="image/png", as_attachment=True, download_name=safe_name)


@stego_bp.route("/extracted/<path:token>", methods=["GET"])
@verified_required
def download_extracted(user, token):
    safe_name = Path(token).name
    if not safe_name.startswith(f"ext_{user['id']}_"):
        return jsonify({"error": "Access denied to extracted attachment."}), 403
    target = Config.STEGO_EXTRACTED_DIR / safe_name
    if not target.exists():
        return jsonify({"error": "Extracted file not found."}), 404
    parts = safe_name.split("_", 3)
    orig_name = parts[3] if len(parts) == 4 else safe_name
    return send_file(str(target), as_attachment=True, download_name=orig_name)


@stego_bp.route("/history", methods=["GET"])
@verified_required
def stego_history(user):
    rows = db.query_all(
        """
        SELECT id, operation, cover_filename, stego_filename, payload_type,
               attached_filename, encryption_alg, payload_bytes, capacity_bytes,
               status, error_message, created_at
        FROM steganography_records
        WHERE user_id = %s
        ORDER BY id DESC LIMIT 40
        """,
        (user["id"],),
    )
    for r in rows:
        if r.get("created_at"):
            r["created_at"] = r["created_at"].isoformat()
        if r["operation"] == "hide" and r["status"] == "success" and r.get("stego_filename"):
            target = Config.STEGO_DIR / r["stego_filename"]
            r["download_url"] = f"/api/stego/download/{r['stego_filename']}" if target.exists() else None
        else:
            r["download_url"] = None
    return jsonify({"history": rows})
