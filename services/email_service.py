"""Email notification and OTP delivery service using SMTP environment variables."""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage
from typing import Any

from config import Config

logger = logging.getLogger(__name__)


def is_smtp_configured() -> bool:
    return bool(Config.SMTP_HOST and Config.SMTP_USER and Config.SMTP_PASSWORD)


def send_otp_email(
    recipient_email: str,
    recipient_name: str,
    otp_code: str,
    purpose_label: str,
    extra_note: str = "",
) -> dict[str, Any]:
    """Send an OTP email via configured SMTP server.

    Never claims an email was sent when SMTP is unconfigured or fails.
    """
    if not is_smtp_configured():
        msg = (
            "SMTP credentials are not configured (set SMTP_HOST, SMTP_PORT, "
            "SMTP_USER, SMTP_PASSWORD in .env)."
        )
        if Config.ALLOW_DEV_OTP_FALLBACK:
            logger.warning("[DEV OTP FALLBACK] %s | %s -> OTP=%s", purpose_label, recipient_email, otp_code)
            return {
                "sent": False,
                "dev_fallback": True,
                "dev_otp": otp_code,
                "detail": f"{msg} Using ALLOW_DEV_OTP_FALLBACK=true for local testing.",
            }
        logger.error("Email not sent (%s): %s", recipient_email, msg)
        return {
            "sent": False,
            "dev_fallback": False,
            "detail": msg,
        }

    email_msg = EmailMessage()
    email_msg["Subject"] = f"SmartStego Cloud - {purpose_label} Verification Code"
    email_msg["From"] = Config.SMTP_FROM or Config.SMTP_USER
    email_msg["To"] = recipient_email

    body = (
        f"Hello {recipient_name},\n\n"
        f"Your SmartStego Cloud one-time verification code for {purpose_label} is:\n\n"
        f"    {otp_code}\n\n"
        f"This code expires in {Config.OTP_EXPIRY_MINUTES} minutes and can only be used once.\n"
        f"{extra_note}\n"
        "If you did not request this code, please ignore this message and review your Security Centre.\n\n"
        "- SmartStego Cloud Security Team"
    )
    email_msg.set_content(body)

    try:
        if Config.SMTP_PORT == 465 and not Config.SMTP_USE_TLS:
            with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
                server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                server.send_message(email_msg)
        else:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
                if Config.SMTP_USE_TLS:
                    server.starttls()
                server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                server.send_message(email_msg)
        return {"sent": True, "dev_fallback": False, "detail": "OTP email sent successfully."}
    except Exception as exc:
        logger.exception("SMTP delivery failed for %s", recipient_email)
        return {
            "sent": False,
            "dev_fallback": False,
            "detail": f"SMTP delivery failed: {exc}",
        }
