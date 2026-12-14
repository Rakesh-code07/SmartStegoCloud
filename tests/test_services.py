"""Unit and service tests for crypto, steganography, watermarking, and email services."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest
from PIL import Image

try:
    import pymupdf as fitz
except ImportError:
    import fitz

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services.crypto_service import (
    decrypt_bytes_aes_gcm,
    decrypt_text_aes_gcm,
    decrypt_with_password,
    encrypt_bytes_aes_gcm,
    encrypt_text_aes_gcm,
    encrypt_with_password,
    generate_file_dek,
    generate_otp,
    hash_secret_value,
    unwrap_dek,
    verify_secret_hash,
    wrap_dek,
)
from services.stego_service import (
    StegoError,
    extract_secret_from_image,
    hide_secret_in_image,
    inspect_cover_capacity,
)
from services.watermark_service import _watermark_image, _watermark_pdf


def _make_png_bytes(width: int = 320, height: int = 240, mode: str = "RGB") -> bytes:
    img = Image.new(mode, (width, height), color=(24, 92, 118))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_jpeg_bytes(width: int = 200, height: int = 200) -> bytes:
    img = Image.new("RGB", (width, height), color=(40, 120, 90))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


def _make_pdf_bytes(text: str = "SmartStego Cloud Confidential Test Report") -> bytes:
    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((72, 100), text, fontsize=14)
    out = doc.tobytes()
    doc.close()
    return out


def test_aes_gcm_text_and_dek_roundtrip():
    ct, nonce, tag = encrypt_text_aes_gcm("Top secret message!", aad="conv:42")
    assert ct != "Top secret message!"
    assert decrypt_text_aes_gcm(ct, nonce, tag, aad="conv:42") == "Top secret message!"

    dek = generate_file_dek()
    wrapped = wrap_dek(dek)
    assert unwrap_dek(wrapped) == dek

    raw = b"binary-confidential-payload-12345"
    f_ct, f_nonce, f_tag = encrypt_bytes_aes_gcm(raw, key=dek, aad=b"FILE-1234")
    assert decrypt_bytes_aes_gcm(f_ct, f_nonce, f_tag, key=dek, aad=b"FILE-1234") == raw


def test_otp_hashing_and_password_encryption():
    otp = generate_otp(6)
    assert len(otp) == 6 and otp.isdigit()
    h = hash_secret_value(otp, salt="99:file_otp:5")
    assert verify_secret_hash(otp, h, salt="99:file_otp:5")
    assert not verify_secret_hash("000000", h, salt="99:file_otp:5")

    enc = encrypt_with_password(b"stego-secret", "strong-key")
    assert decrypt_with_password(enc, "strong-key") == b"stego-secret"
    with pytest.raises(Exception):
        decrypt_with_password(enc, "wrong-key")


def test_stego_hide_extract_text_and_attachment():
    cover_bytes = _make_png_bytes(400, 300)
    cap_info = inspect_cover_capacity(cover_bytes)
    assert cap_info["format"] == "PNG"
    assert cap_info["capacity_bytes"] > 40_000

    res = hide_secret_in_image(
        cover_bytes=cover_bytes,
        password="secret-stego-password",
        secret_text="Meet at Lab 3 at 10:00 AM.",
        attached_filename="notes.txt",
        attached_mime="text/plain",
        attached_bytes=b"Confidential attachment content",
    )
    stego_png = res["stego_png_bytes"]
    assert stego_png != cover_bytes

    extracted = extract_secret_from_image(stego_png, password="secret-stego-password")
    assert extracted["secret_text"] == "Meet at Lab 3 at 10:00 AM."
    assert extracted["file_name"] == "notes.txt"
    assert extracted["file_bytes"] == b"Confidential attachment content"


def test_stego_wrong_password_unsupported_format_and_capacity():
    cover_bytes = _make_png_bytes(200, 200)
    res = hide_secret_in_image(cover_bytes, password="correct-password", secret_text="Hello")

    with pytest.raises(StegoError, match="Incorrect decryption password"):
        extract_secret_from_image(res["stego_png_bytes"], password="wrong-password")

    jpeg_bytes = _make_jpeg_bytes()
    with pytest.raises(StegoError, match="Unsupported cover image format"):
        hide_secret_in_image(jpeg_bytes, password="pass123", secret_text="Hello")

    tiny_png = _make_png_bytes(10, 10)
    with pytest.raises(StegoError, match="Payload too large"):
        hide_secret_in_image(tiny_png, password="pass123", secret_text="Too large for 10x10 cover")


def test_dynamic_watermark_pdf_and_image():
    pdf_bytes = _make_pdf_bytes("Quarterly Budget Report 2026")
    diag = "CONFIDENTIAL | @bob (SS-1234ABCD) | FILE-9988"
    footer = "CONFIDENTIAL • Recipient: @bob (SS-1234ABCD) • File: FILE-9988 • WM: WM-112233 • 2026-12-03"
    wm_pdf = _watermark_pdf(pdf_bytes, diag, footer)

    doc = fitz.open(stream=wm_pdf, filetype="pdf")
    text = doc[0].get_text()
    doc.close()
    assert "Quarterly Budget Report 2026" in text
    assert "@bob" in text
    assert "WM-112233" in text

    img_bytes = _make_png_bytes(600, 400)
    wm_img = _watermark_image(img_bytes, "png", diag, footer)
    parsed = Image.open(io.BytesIO(wm_img))
    assert parsed.size == (600, 400)
