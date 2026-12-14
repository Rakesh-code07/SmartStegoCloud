"""Cryptographic primitives: AES-256-GCM, PBKDF2, DEK wrapping, and OTP hashing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import Config

PBKDF2_ITERATIONS = 200_000


def generate_unique_uid(prefix: str = "SS") -> str:
    return f"{prefix}-{secrets.token_hex(4).upper()}"


def generate_otp(digits: int = 6) -> str:
    upper = 10**digits
    return f"{secrets.randbelow(upper):0{digits}d}"


def hash_secret_value(value: str, salt: str = "") -> str:
    """Hash OTPs or verification tokens with HMAC-SHA256 using the app master key."""
    msg = f"{salt}:{value}".encode("utf-8")
    return hmac.new(Config.MASTER_KEY_BYTES, msg, hashlib.sha256).hexdigest()


def verify_secret_hash(value: str, expected_hash: str, salt: str = "") -> bool:
    candidate = hash_secret_value(value, salt)
    return hmac.compare_digest(candidate, expected_hash)


def encrypt_bytes_aes_gcm(
    plaintext: bytes,
    key: bytes | None = None,
    aad: bytes | None = None,
) -> Tuple[bytes, bytes, bytes]:
    """Return (ciphertext_without_tag, nonce_12b, tag_16b)."""
    active_key = key or Config.MASTER_KEY_BYTES
    nonce = os.urandom(12)
    aesgcm = AESGCM(active_key)
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, aad)
    return ct_and_tag[:-16], nonce, ct_and_tag[-16:]


def decrypt_bytes_aes_gcm(
    ciphertext: bytes,
    nonce: bytes,
    tag: bytes,
    key: bytes | None = None,
    aad: bytes | None = None,
) -> bytes:
    active_key = key or Config.MASTER_KEY_BYTES
    aesgcm = AESGCM(active_key)
    return aesgcm.decrypt(nonce, ciphertext + tag, aad)


def encrypt_text_aes_gcm(plaintext: str, aad: str = "") -> Tuple[str, str, str]:
    """Encrypt UTF-8 text and return base64 (ciphertext, nonce, tag)."""
    ct, nonce, tag = encrypt_bytes_aes_gcm(
        plaintext.encode("utf-8"),
        key=Config.MASTER_KEY_BYTES,
        aad=aad.encode("utf-8") if aad else None,
    )
    return (
        base64.b64encode(ct).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
        base64.b64encode(tag).decode("ascii"),
    )


def decrypt_text_aes_gcm(ct_b64: str, nonce_b64: str, tag_b64: str, aad: str = "") -> str:
    ct = base64.b64decode(ct_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    pt = decrypt_bytes_aes_gcm(
        ct,
        nonce,
        tag,
        key=Config.MASTER_KEY_BYTES,
        aad=aad.encode("utf-8") if aad else None,
    )
    return pt.decode("utf-8")


def generate_file_dek() -> bytes:
    return os.urandom(32)


def wrap_dek(dek: bytes) -> str:
    ct, nonce, tag = encrypt_bytes_aes_gcm(dek, key=Config.MASTER_KEY_BYTES, aad=b"DEK-WRAP")
    blob = nonce + tag + ct
    return base64.b64encode(blob).decode("ascii")


def unwrap_dek(wrapped_b64: str) -> bytes:
    blob = base64.b64decode(wrapped_b64)
    nonce = blob[:12]
    tag = blob[12:28]
    ct = blob[28:]
    return decrypt_bytes_aes_gcm(ct, nonce, tag, key=Config.MASTER_KEY_BYTES, aad=b"DEK-WRAP")


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_with_password(plaintext: bytes, password: str) -> bytes:
    """Return salt(16) + nonce(12) + tag(16) + ciphertext."""
    if not password:
        raise ValueError("Encryption password cannot be empty.")
    salt = os.urandom(16)
    key = derive_key_from_password(password, salt)
    ct, nonce, tag = encrypt_bytes_aes_gcm(plaintext, key=key, aad=b"SMARTSTEGO-PAYLOAD")
    return salt + nonce + tag + ct


def decrypt_with_password(blob: bytes, password: str) -> bytes:
    if len(blob) < 44:
        raise ValueError("Encrypted payload is truncated or invalid.")
    if not password:
        raise ValueError("Decryption password cannot be empty.")
    salt = blob[:16]
    nonce = blob[16:28]
    tag = blob[28:44]
    ct = blob[44:]
    key = derive_key_from_password(password, salt)
    return decrypt_bytes_aes_gcm(ct, nonce, tag, key=key, aad=b"SMARTSTEGO-PAYLOAD")
