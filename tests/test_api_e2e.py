"""End-to-end Flask + MySQL integration tests for SmartStego Cloud.

Requires valid MySQL credentials in .env or environment variables.
"""

from __future__ import annotations

import io
import os
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import mysql.connector
import pytest
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import Config  # noqa: E402


def _mysql_available() -> bool:
    try:
        conn = mysql.connector.connect(
            host=Config.MYSQL_HOST,
            port=Config.MYSQL_PORT,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
        )
        conn.close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _mysql_available(),
    reason="MySQL server credentials not configured in .env for live DB integration test.",
)


@pytest.fixture()
def app_ctx(monkeypatch):
    monkeypatch.setattr(Config, "ALLOW_DEV_OTP_FALLBACK", True)
    from app import create_app

    app, socketio = create_app(initialize_database=True)
    app.config["TESTING"] = True
    return app, socketio


def _make_png() -> io.BytesIO:
    img = Image.new("RGB", (300, 220), color=(15, 118, 110))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf


def test_full_e2e_user_chat_file_stego_monitoring(app_ctx):
    app, _ = app_ctx
    tag = uuid.uuid4().hex[:6]
    alice_c = app.test_client()
    bob_c = app.test_client()
    eve_c = app.test_client()

    # 1. Register Alice, Bob, Eve + duplicate email check + OTP verification
    r_a = alice_c.post("/api/auth/register", json={
        "username": f"alice_{tag}",
        "display_name": "Alice Test",
        "email": f"alice_{tag}@example.com",
        "password": "Password123!",
    })
    assert r_a.status_code == 201
    otp_a = r_a.get_json()["dev_otp"]

    # Duplicate email rejected
    r_dup = alice_c.post("/api/auth/register", json={
        "username": f"alice2_{tag}",
        "email": f"alice_{tag}@example.com",
        "password": "Password123!",
    })
    assert r_dup.status_code == 409

    # Unverified login blocked
    r_unv = alice_c.post("/api/auth/login", json={
        "identifier": f"alice_{tag}",
        "password": "Password123!",
    })
    assert r_unv.status_code == 403

    # Verify Alice
    assert alice_c.post("/api/auth/verify-email", json={
        "email": f"alice_{tag}@example.com",
        "otp": otp_a,
    }).status_code == 200

    # Register & Verify Bob and Eve
    r_b = bob_c.post("/api/auth/register", json={
        "username": f"bob_{tag}",
        "display_name": "Bob Test",
        "email": f"bob_{tag}@example.com",
        "password": "Password123!",
    })
    bob_id = bob_c.post("/api/auth/verify-email", json={
        "email": f"bob_{tag}@example.com",
        "otp": r_b.get_json()["dev_otp"],
    }).get_json()["user"]["id"]

    r_e = eve_c.post("/api/auth/register", json={
        "username": f"eve_{tag}",
        "display_name": "Eve Intruder",
        "email": f"eve_{tag}@example.com",
        "password": "Password123!",
    })
    eve_c.post("/api/auth/verify-email", json={
        "email": f"eve_{tag}@example.com",
        "otp": r_e.get_json()["dev_otp"],
    })

    # 2. Search users (no email leaked)
    search_res = alice_c.get(f"/api/users/search?q=bob_{tag}").get_json()
    assert len(search_res["users"]) == 1
    assert "email" not in search_res["users"][0]

    # 3. Private chat + Confidential text message + anti-forwarding
    conv_id = alice_c.post("/api/conversations/private", json={"recipient_id": bob_id}).get_json()["conversation_id"]
    msg_res = alice_c.post(f"/api/conversations/{conv_id}/messages", json={
        "content": "Confidential secret note",
        "sharing_mode": "confidential",
    })
    assert msg_res.status_code == 201
    msg_id = msg_res.get_json()["message"]["id"]

    # Bob reads it
    msgs = bob_c.get(f"/api/conversations/{conv_id}/messages").get_json()["messages"]
    assert any(m["content"] == "Confidential secret note" for m in msgs)

    # Bob forwarding confidential message is blocked (403)
    fwd_block = bob_c.post(f"/api/messages/{msg_id}/forward", json={"target_conversation_id": conv_id})
    assert fwd_block.status_code == 403

    # 4. Confidential File Sharing + OTP Unlock + Watermark + Location Consent + Unauthorized Block + Revoke
    share_res = alice_c.post("/api/files/share", data={
        "conversation_id": str(conv_id),
        "sharing_mode": "confidential",
        "caption": "Confidential PNG",
        "file": (_make_png(), "diagram.png"),
    }, content_type="multipart/form-data")
    assert share_res.status_code == 201
    file_id = share_res.get_json()["file_id"]

    # Eve (unauthorized) cannot access
    assert eve_c.get(f"/api/files/{file_id}/access").status_code == 403

    # Bob must verify OTP before opening
    assert bob_c.get(f"/api/files/{file_id}/access").status_code == 403
    otp_req = bob_c.post(f"/api/files/{file_id}/request-otp")
    assert otp_req.status_code == 200
    file_otp = otp_req.get_json()["dev_otp"]

    # Wrong OTP fails
    assert bob_c.post(f"/api/files/{file_id}/verify-otp", json={"otp": "000000"}).status_code == 400

    # Valid OTP + Consented GPS
    assert bob_c.post(f"/api/files/{file_id}/verify-otp", json={
        "otp": file_otp,
        "location_consent": "granted",
        "gps_lat": 12.9716,
        "gps_lng": 77.5946,
    }).status_code == 200

    # Bob opens watermarked image
    access_res = bob_c.get(f"/api/files/{file_id}/access?mode=preview")
    assert access_res.status_code == 200
    assert access_res.headers.get("X-Watermark-Ref", "").startswith("WM-")

    # Revoke file -> Bob immediately blocked
    assert alice_c.post(f"/api/files/{file_id}/revoke").status_code == 200
    assert bob_c.get(f"/api/files/{file_id}/access").status_code == 403

    # 5. Scheduled & Expired File Enforcement
    past_dt = (datetime.now() - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M")
    exp_res = alice_c.post("/api/files/share", data={
        "conversation_id": str(conv_id),
        "sharing_mode": "confidential",
        "expires_at": past_dt,
        "file": (_make_png(), "expired.png"),
    }, content_type="multipart/form-data")
    assert exp_res.status_code == 201
    exp_file_id = exp_res.get_json()["file_id"]
    assert bob_c.get(f"/api/files/{exp_file_id}/access").status_code == 410

    future_dt = (datetime.now() + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M")
    sched_res = alice_c.post("/api/files/share", data={
        "conversation_id": str(conv_id),
        "sharing_mode": "confidential",
        "available_from": future_dt,
        "file": (_make_png(), "scheduled.png"),
    }, content_type="multipart/form-data")
    assert sched_res.status_code == 201
    sched_file_id = sched_res.get_json()["file_id"]
    assert bob_c.get(f"/api/files/{sched_file_id}/access").status_code == 403

    # 6. Group Chat + Add/Remove Member
    grp_res = alice_c.post("/api/groups", json={
        "name": f"SecGroup_{tag}",
        "member_ids": [bob_id],
    })
    assert grp_res.status_code == 201
    group_id = grp_res.get_json()["group_id"]
    assert alice_c.delete(f"/api/groups/{group_id}/members/{bob_id}").status_code == 200

    # 7. Steganography Hide & Extract via API
    hide_res = alice_c.post("/api/stego/hide", data={
        "cover_image": (_make_png(), "cover.png"),
        "secret_text": "Hidden via API",
        "password": "stego-key-99",
    }, content_type="multipart/form-data")
    assert hide_res.status_code == 201
    dl_url = hide_res.get_json()["download_url"]
    stego_png = alice_c.get(dl_url).data

    ext_res = alice_c.post("/api/stego/extract", data={
        "stego_image": (io.BytesIO(stego_png), "stego.png"),
        "password": "stego-key-99",
    }, content_type="multipart/form-data")
    assert ext_res.status_code == 200
    assert ext_res.get_json()["secret_text"] == "Hidden via API"

    # 7. Security Centre Overview reflects real data
    sec = alice_c.get("/api/security/overview").get_json()
    assert sec["metrics"]["total_shared"] >= 1
    assert sec["metrics"]["revoked_files"] >= 1
    assert sec["metrics"]["successful_accesses"] >= 1
    assert sec["metrics"]["failed_attempts"] >= 1
