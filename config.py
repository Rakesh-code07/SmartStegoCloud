"""Application configuration for SmartStego Cloud."""

from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_or_create_dev_secret(filename: str, env_var: str) -> str:
    val = os.getenv(env_var, "").strip()
    if val and not val.startswith("change-this"):
        return val
    storage_root = BASE_DIR / "storage"
    storage_root.mkdir(parents=True, exist_ok=True)
    key_file = storage_root / filename
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


class Config:
    BASE_DIR = BASE_DIR
    STORAGE_DIR = BASE_DIR / "storage"
    ENCRYPTED_FILES_DIR = STORAGE_DIR / "encrypted_files"
    STEGO_DIR = STORAGE_DIR / "stego"
    STEGO_EXTRACTED_DIR = STORAGE_DIR / "stego_extracted"
    GROUP_AVATAR_DIR = STORAGE_DIR / "group_avatars"
    WATERMARK_DIR = STORAGE_DIR / "watermarked_cache"

    SECRET_KEY = _load_or_create_dev_secret(".flask_secret", "FLASK_SECRET_KEY")
    _MASTER_RAW = _load_or_create_dev_secret(".master_key", "APP_MASTER_KEY")
    MASTER_KEY_BYTES = (
        bytes.fromhex(_MASTER_RAW)
        if len(_MASTER_RAW) == 64 and all(c in "0123456789abcdefABCDEF" for c in _MASTER_RAW)
        else hashlib.sha256(_MASTER_RAW.encode("utf-8")).digest()
    )

    FLASK_ENV = os.getenv("FLASK_ENV", "development")
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "5000"))

    # MySQL settings
    MYSQL_HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "smartstego_cloud")

    # SMTP Email settings
    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER = os.getenv("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
    SMTP_FROM = os.getenv("SMTP_FROM", "").strip() or SMTP_USER
    SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)
    ALLOW_DEV_OTP_FALLBACK = _env_bool("ALLOW_DEV_OTP_FALLBACK", False)

    # Session & Upload Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = 30 * 1024 * 1024  # 30 MB max request

    # OTP & File Policy Defaults
    OTP_EXPIRY_MINUTES = 10
    OTP_MAX_ATTEMPTS = 5
    OTP_RESEND_COOLDOWN_SECONDS = 30
    FILE_OTP_SESSION_MINUTES = 15

    # Allowed Shared File Extensions
    ALLOWED_SHARE_EXTENSIONS = {
        # Documents
        "pdf", "doc", "docx", "xls", "xlsx", "txt",
        # Images
        "jpg", "jpeg", "png",
        # Audio
        "mp3", "wav", "ogg", "m4a",
        # Video
        "mp4", "webm", "mov",
    }
    ALLOWED_STEGO_COVER_EXTENSIONS = {"png", "bmp", "tif", "tiff"}
    ALLOWED_AVATAR_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

    @classmethod
    def ensure_directories(cls) -> None:
        for path in (
            cls.STORAGE_DIR,
            cls.ENCRYPTED_FILES_DIR,
            cls.STEGO_DIR,
            cls.STEGO_EXTRACTED_DIR,
            cls.GROUP_AVATAR_DIR,
            cls.WATERMARK_DIR,
        ):
            path.mkdir(parents=True, exist_ok=True)
