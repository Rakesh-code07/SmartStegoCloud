"""LSB Image Steganography service with AES-256-GCM payload encryption."""

from __future__ import annotations

import base64
import io
import json
import struct
import zlib
from typing import Any

import numpy as np
from cryptography.exceptions import InvalidTag
from PIL import Image, UnidentifiedImageError

from services.crypto_service import decrypt_with_password, encrypt_with_password

STEGO_MAGIC = b"STG2"
HEADER_BYTES = 8  # 4 bytes magic + 4 bytes big-endian payload length
SUPPORTED_COVER_FORMATS = {"PNG", "BMP", "TIFF"}


class StegoError(Exception):
    """Raised on validation, capacity, format, or decryption failures."""


def _open_cover_image(image_bytes: bytes) -> tuple[Image.Image, str]:
    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except (UnidentifiedImageError, OSError) as exc:
        raise StegoError("Uploaded file is not a valid readable image.") from exc

    fmt = (img.format or "").upper()
    if fmt not in SUPPORTED_COVER_FORMATS:
        raise StegoError(
            f"Unsupported cover image format '{fmt or 'UNKNOWN'}'. "
            "Use a lossless PNG, BMP, or TIFF image because lossy formats (like JPEG) corrupt hidden LSB bits."
        )
    if getattr(img, "is_animated", False):
        raise StegoError("Animated images are not supported for LSB steganography.")
    return img, fmt


def calculate_capacity_bytes(width: int, height: int) -> int:
    total_bits = width * height * 3
    usable_bytes = (total_bits // 8) - HEADER_BYTES
    return max(0, usable_bytes)


def inspect_cover_capacity(image_bytes: bytes) -> dict[str, Any]:
    img, fmt = _open_cover_image(image_bytes)
    width, height = img.size
    cap = calculate_capacity_bytes(width, height)
    return {
        "format": fmt,
        "width": width,
        "height": height,
        "capacity_bytes": cap,
    }


def hide_secret_in_image(
    cover_bytes: bytes,
    password: str,
    secret_text: str = "",
    attached_filename: str | None = None,
    attached_mime: str | None = None,
    attached_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Encrypt secret text and/or file and embed into RGB LSBs, returning PNG bytes."""
    if not secret_text and not attached_bytes:
        raise StegoError("Provide a secret message, an attached file, or both.")
    if not password or len(password) < 4:
        raise StegoError("Encryption password/key must be at least 4 characters.")

    img, fmt = _open_cover_image(cover_bytes)
    width, height = img.size
    capacity = calculate_capacity_bytes(width, height)

    payload_obj: dict[str, Any] = {
        "text": secret_text or "",
        "file_name": attached_filename,
        "file_mime": attached_mime,
        "file_b64": base64.b64encode(attached_bytes).decode("ascii") if attached_bytes else None,
    }
    raw_json = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw_json, level=6)
    encrypted_payload = encrypt_with_password(compressed, password)

    if len(encrypted_payload) > capacity:
        raise StegoError(
            f"Payload too large for this cover image: needs {len(encrypted_payload):,} bytes "
            f"(after compression & AES-256-GCM encryption), but image capacity is {capacity:,} bytes. "
            "Use a larger cover image or smaller attachment."
        )

    alpha_channel: Image.Image | None = None
    if img.mode == "RGBA":
        alpha_channel = img.getchannel("A")
        rgb_img = img.convert("RGB")
    else:
        rgb_img = img.convert("RGB")

    arr = np.array(rgb_img, dtype=np.uint8)
    flat = arr.reshape(-1)

    header = STEGO_MAGIC + struct.pack(">I", len(encrypted_payload))
    full_blob = header + encrypted_payload
    bit_stream = np.unpackbits(np.frombuffer(full_blob, dtype=np.uint8))

    # Embed bits into the LSB of RGB channels
    flat[: bit_stream.size] = (flat[: bit_stream.size] & 0xFE) | bit_stream
    stego_rgb = Image.fromarray(flat.reshape(arr.shape), mode="RGB")

    if alpha_channel is not None:
        stego_rgb = stego_rgb.convert("RGBA")
        stego_rgb.putalpha(alpha_channel)

    out_buf = io.BytesIO()
    stego_rgb.save(out_buf, format="PNG", optimize=False)

    payload_type = (
        "text_and_file"
        if (secret_text and attached_bytes)
        else ("file" if attached_bytes else "text")
    )
    return {
        "stego_png_bytes": out_buf.getvalue(),
        "cover_format": fmt,
        "width": width,
        "height": height,
        "payload_bytes": len(encrypted_payload),
        "capacity_bytes": capacity,
        "payload_type": payload_type,
    }


def extract_secret_from_image(stego_bytes: bytes, password: str) -> dict[str, Any]:
    """Extract and decrypt hidden payload from a stego image."""
    if not password:
        raise StegoError("Decryption password/key is required.")

    img, fmt = _open_cover_image(stego_bytes)
    width, height = img.size
    capacity = calculate_capacity_bytes(width, height)

    rgb_img = img.convert("RGB")
    flat = np.array(rgb_img, dtype=np.uint8).reshape(-1)

    header_bits_needed = HEADER_BYTES * 8
    if flat.size < header_bits_needed:
        raise StegoError("Image is too small to contain SmartStego data.")

    header_bytes = np.packbits(flat[:header_bits_needed] & 1).tobytes()
    magic = header_bytes[:4]
    if magic != STEGO_MAGIC:
        raise StegoError("No valid SmartStego hidden payload detected in this image.")

    (payload_len,) = struct.unpack(">I", header_bytes[4:8])
    if payload_len <= 0 or payload_len > capacity:
        raise StegoError("Corrupted stego header or invalid payload length.")

    total_bits_needed = (HEADER_BYTES + payload_len) * 8
    if flat.size < total_bits_needed:
        raise StegoError("Image data is truncated and cannot be extracted.")

    payload_bits = flat[header_bits_needed:total_bits_needed] & 1
    encrypted_payload = np.packbits(payload_bits).tobytes()

    try:
        compressed = decrypt_with_password(encrypted_payload, password)
        raw_json = zlib.decompress(compressed)
        payload_obj = json.loads(raw_json.decode("utf-8"))
    except (InvalidTag, ValueError) as exc:
        raise StegoError("Incorrect decryption password/key or tampered stego image.") from exc
    except (zlib.error, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise StegoError("Failed to decode extracted stego payload.") from exc

    file_bytes = None
    if payload_obj.get("file_b64"):
        file_bytes = base64.b64decode(payload_obj["file_b64"])

    return {
        "format": fmt,
        "secret_text": payload_obj.get("text") or "",
        "file_name": payload_obj.get("file_name"),
        "file_mime": payload_obj.get("file_mime"),
        "file_bytes": file_bytes,
        "payload_bytes": payload_len,
        "capacity_bytes": capacity,
    }
