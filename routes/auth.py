"""Authentication, email OTP verification, profile, and password reset routes."""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta

from flask import Blueprint, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import db
from config import Config
from routes import get_current_user, serialize_user_self, verified_required
from services.crypto_service import (
    generate_otp,
    generate_unique_uid,
    hash_secret_value,
    verify_secret_hash,
)
from services.email_service import is_smtp_configured, send_otp_email

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
AVATAR_COLORS = ["#0f766e", "#0369a1", "#1d4ed8", "#047857", "#1e3a8a", "#0d9488"]


def _issue_verification_otp(user_id: int, email: str, purpose: str, display_name: str) -> dict:
    # Invalidate previous unconsumed OTPs for same user & purpose
    db.execute(
        """
        UPDATE email_verifications
        SET consumed_at = NOW()
        WHERE user_id = %s AND purpose = %s AND consumed_at IS NULL
        """,
        (user_id, purpose),
    )

    otp_code = generate_otp(6)
    token = secrets.token_urlsafe(24)
    otp_hash = hash_secret_value(otp_code, salt=f"{user_id}:{purpose}")
    token_hash = hash_secret_value(token, salt=f"{user_id}:{purpose}")
    expires_at = (datetime.now() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).replace(microsecond=0)

    db.execute(
        """
        INSERT INTO email_verifications (user_id, email, purpose, otp_hash, token_hash, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (user_id, email, purpose, otp_hash, token_hash, expires_at),
    )

    purpose_label = "Account Registration" if purpose == "register" else "Password Reset"
    email_res = send_otp_email(email, display_name, otp_code, purpose_label)
    return email_res


@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    email = (data.get("email") or "").strip().lower()
    display_name = (data.get("display_name") or "").strip() or username
    password = data.get("password") or ""

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-30 characters (letters, numbers, underscores)."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400

    existing_email = db.query_one("SELECT id FROM users WHERE email = %s", (email,))
    if existing_email:
        return jsonify({"error": "An account with this email already exists."}), 409

    existing_user = db.query_one("SELECT id FROM users WHERE username = %s", (username,))
    if existing_user:
        return jsonify({"error": "This username is already taken."}), 409

    unique_uid = generate_unique_uid("SS")
    while db.query_one("SELECT id FROM users WHERE unique_uid = %s", (unique_uid,)):
        unique_uid = generate_unique_uid("SS")

    password_hash = generate_password_hash(password)
    avatar_color = secrets.choice(AVATAR_COLORS)

    user_id = db.execute(
        """
        INSERT INTO users (unique_uid, username, email, password_hash, display_name, avatar_color, is_verified)
        VALUES (%s, %s, %s, %s, %s, %s, 0)
        """,
        (unique_uid, username, email, password_hash, display_name[:100], avatar_color),
    )

    email_res = _issue_verification_otp(user_id, email, "register", display_name)

    resp = {
        "message": "Account created. Please verify your email with the OTP code.",
        "email": email,
        "unique_uid": unique_uid,
        "email_sent": email_res["sent"],
        "email_detail": email_res["detail"],
    }
    if email_res.get("dev_fallback"):
        resp["dev_otp"] = email_res["dev_otp"]
        resp["dev_fallback"] = True
    return jsonify(resp), 201


@auth_bp.route("/verify-email", methods=["POST"])
def verify_email():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()

    if not email or not otp:
        return jsonify({"error": "Email and OTP code are required."}), 400

    user = db.query_one("SELECT * FROM users WHERE email = %s", (email,))
    if not user:
        return jsonify({"error": "Account not found."}), 404
    if user["is_verified"]:
        session["user_id"] = user["id"]
        return jsonify({"message": "Account already verified.", "user": serialize_user_self(user)})

    ev = db.query_one(
        """
        SELECT * FROM email_verifications
        WHERE user_id = %s AND purpose = 'register' AND consumed_at IS NULL
        ORDER BY id DESC LIMIT 1
        """,
        (user["id"],),
    )
    if not ev:
        return jsonify({"error": "No active verification OTP found. Please request a new code."}), 400

    if datetime.now() > ev["expires_at"]:
        return jsonify({"error": "Verification OTP has expired. Please request a new code."}), 400

    if ev["attempts"] >= Config.OTP_MAX_ATTEMPTS:
        return jsonify({"error": "Too many failed attempts. Please request a new verification OTP."}), 429

    if not verify_secret_hash(otp, ev["otp_hash"], salt=f"{user['id']}:register"):
        db.execute("UPDATE email_verifications SET attempts = attempts + 1 WHERE id = %s", (ev["id"],))
        return jsonify({"error": "Invalid verification OTP."}), 400

    db.execute("UPDATE email_verifications SET consumed_at = NOW() WHERE id = %s", (ev["id"],))
    db.execute("UPDATE users SET is_verified = 1, is_online = 1, last_seen = NOW() WHERE id = %s", (user["id"],))

    session.clear()
    session["user_id"] = user["id"]
    fresh_user = get_current_user()
    return jsonify({"message": "Email verified successfully.", "user": serialize_user_self(fresh_user)})


@auth_bp.route("/resend-verification", methods=["POST"])
def resend_verification():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "Email is required."}), 400

    user = db.query_one("SELECT * FROM users WHERE email = %s", (email,))
    if not user:
        return jsonify({"error": "Account not found."}), 404
    if user["is_verified"]:
        return jsonify({"message": "Account is already verified."})

    last_ev = db.query_one(
        """
        SELECT last_sent_at FROM email_verifications
        WHERE user_id = %s AND purpose = 'register'
        ORDER BY id DESC LIMIT 1
        """,
        (user["id"],),
    )
    if last_ev and last_ev["last_sent_at"]:
        elapsed = (datetime.now() - last_ev["last_sent_at"]).total_seconds()
        if elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
            wait_s = int(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)
            return jsonify({"error": f"Please wait {wait_s}s before resending OTP."}), 429

    email_res = _issue_verification_otp(user["id"], email, "register", user["display_name"])
    resp = {
        "message": "Verification OTP re-issued.",
        "email_sent": email_res["sent"],
        "email_detail": email_res["detail"],
    }
    if email_res.get("dev_fallback"):
        resp["dev_otp"] = email_res["dev_otp"]
        resp["dev_fallback"] = True
    return jsonify(resp)


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required."}), 400

    user = db.query_one(
        "SELECT * FROM users WHERE email = %s OR username = %s OR unique_uid = %s",
        (identifier, identifier, identifier.upper()),
    )
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials."}), 401

    if not user["is_verified"]:
        return jsonify({
            "error": "Your email is not verified yet. Please verify your account to continue.",
            "needs_verification": True,
            "email": user["email"],
        }), 403

    db.execute("UPDATE users SET is_online = 1, last_seen = NOW() WHERE id = %s", (user["id"],))
    session.clear()
    session["user_id"] = user["id"]
    fresh = get_current_user()
    return jsonify({"message": "Logged in successfully.", "user": serialize_user_self(fresh)})


@auth_bp.route("/logout", methods=["POST"])
def logout():
    user_id = session.get("user_id")
    if user_id:
        db.execute("UPDATE users SET is_online = 0, last_seen = NOW() WHERE id = %s", (user_id,))
    session.clear()
    return jsonify({"message": "Logged out."})


@auth_bp.route("/me", methods=["GET"])
def me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False, "smtp_configured": is_smtp_configured()}), 200
    return jsonify({
        "authenticated": True,
        "user": serialize_user_self(user),
        "smtp_configured": is_smtp_configured(),
    })


@auth_bp.route("/profile", methods=["PUT"])
@verified_required
def update_profile(user):
    data = request.get_json(silent=True) or {}
    display_name = (data.get("display_name") or user["display_name"]).strip()[:100]
    bio = (data.get("bio") if data.get("bio") is not None else user["bio"]).strip()[:255]
    avatar_color = (data.get("avatar_color") or user["avatar_color"]).strip()[:20]

    if not display_name:
        return jsonify({"error": "Display name cannot be empty."}), 400

    db.execute(
        "UPDATE users SET display_name = %s, bio = %s, avatar_color = %s WHERE id = %s",
        (display_name, bio, avatar_color, user["id"]),
    )
    updated = get_current_user()
    return jsonify({"message": "Profile updated.", "user": serialize_user_self(updated)})


@auth_bp.route("/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400

    user = db.query_one("SELECT * FROM users WHERE email = %s", (email,))
    if not user:
        return jsonify({"message": "If an account exists for that email, a reset code has been issued."})

    last_ev = db.query_one(
        """
        SELECT last_sent_at FROM email_verifications
        WHERE user_id = %s AND purpose = 'reset_password'
        ORDER BY id DESC LIMIT 1
        """,
        (user["id"],),
    )
    if last_ev and last_ev["last_sent_at"]:
        elapsed = (datetime.now() - last_ev["last_sent_at"]).total_seconds()
        if elapsed < Config.OTP_RESEND_COOLDOWN_SECONDS:
            wait_s = int(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)
            return jsonify({"error": f"Please wait {wait_s}s before requesting another reset code."}), 429

    email_res = _issue_verification_otp(user["id"], email, "reset_password", user["display_name"])
    resp = {
        "message": "If an account exists for that email, a reset code has been issued.",
        "email_sent": email_res["sent"],
        "email_detail": email_res["detail"],
    }
    if email_res.get("dev_fallback"):
        resp["dev_otp"] = email_res["dev_otp"]
        resp["dev_fallback"] = True
    return jsonify(resp)


@auth_bp.route("/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()
    new_password = data.get("new_password") or ""

    if not email or not otp or len(new_password) < 8:
        return jsonify({"error": "Email, OTP code, and a new password (min 8 chars) are required."}), 400

    user = db.query_one("SELECT * FROM users WHERE email = %s", (email,))
    if not user:
        return jsonify({"error": "Invalid reset request."}), 400

    ev = db.query_one(
        """
        SELECT * FROM email_verifications
        WHERE user_id = %s AND purpose = 'reset_password' AND consumed_at IS NULL
        ORDER BY id DESC LIMIT 1
        """,
        (user["id"],),
    )
    if not ev or datetime.now() > ev["expires_at"]:
        return jsonify({"error": "Reset code is missing or expired."}), 400
    if ev["attempts"] >= Config.OTP_MAX_ATTEMPTS:
        return jsonify({"error": "Too many invalid attempts. Request a new reset code."}), 429

    if not verify_secret_hash(otp, ev["otp_hash"], salt=f"{user['id']}:reset_password"):
        db.execute("UPDATE email_verifications SET attempts = attempts + 1 WHERE id = %s", (ev["id"],))
        return jsonify({"error": "Invalid reset OTP code."}), 400

    new_hash = generate_password_hash(new_password)
    db.execute("UPDATE users SET password_hash = %s, is_verified = 1 WHERE id = %s", (new_hash, user["id"]))
    db.execute("UPDATE email_verifications SET consumed_at = NOW() WHERE id = %s", (ev["id"],))
    return jsonify({"message": "Password reset successfully. You can now sign in."})
