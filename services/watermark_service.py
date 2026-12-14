"""Dynamic recipient-based watermarking for PDFs and images."""

from __future__ import annotations

import io
import math
import secrets
from datetime import datetime, timezone
from typing import Any

from PIL import Image, ImageDraw, ImageFont

try:
    import pymupdf as fitz
except ImportError:  # pragma: no cover
    import fitz

import db


def _build_watermark_labels(
    recipient_username: str,
    recipient_uid: str,
    file_ref: str,
    watermark_ref: str,
    timestamp_str: str,
) -> tuple[str, str]:
    diag_label = f"CONFIDENTIAL | @{recipient_username} ({recipient_uid}) | {file_ref}"
    footer_label = (
        f"CONFIDENTIAL • Recipient: @{recipient_username} ({recipient_uid}) "
        f"• File: {file_ref} • WM: {watermark_ref} • {timestamp_str}"
    )
    return diag_label, footer_label


def _watermark_pdf(pdf_bytes: bytes, diag_label: str, footer_label: str) -> bytes:
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        for page in doc:
            rect = page.rect
            w, h = rect.width, rect.height
            # Diagonal tiled watermarks (semi-transparent teal-navy)
            font_size = max(11, min(18, w / 36))
            cols = [w * 0.25, w * 0.72]
            rows = [h * 0.22, h * 0.50, h * 0.78]
            for cx in cols:
                for ry in rows:
                    tw = fitz.get_text_length(diag_label, fontname="helv", fontsize=font_size)
                    # Rotate 30 degrees around center using insert_text with morph
                    pivot = fitz.Point(cx, ry)
                    start = fitz.Point(cx - tw / 2, ry)
                    mat = fitz.Matrix(-30)
                    page.insert_text(
                        start,
                        diag_label,
                        fontname="helv",
                        fontsize=font_size,
                        color=(0.06, 0.30, 0.38),
                        fill_opacity=0.18,
                        morph=(pivot, mat),
                        overlay=True,
                    )

            # Bottom traceability footer strip
            footer_rect = fitz.Rect(18, max(12, h - 26), w - 18, h - 8)
            page.draw_rect(
                footer_rect,
                color=(0.05, 0.16, 0.27),
                fill=(0.05, 0.16, 0.27),
                fill_opacity=0.10,
                stroke_opacity=0.18,
                overlay=True,
            )
            page.insert_textbox(
                footer_rect,
                footer_label,
                fontname="helv",
                fontsize=7.8,
                color=(0.05, 0.22, 0.32),
                fill_opacity=0.72,
                align=fitz.TEXT_ALIGN_CENTER,
                overlay=True,
            )

        out = doc.tobytes(deflate=True)
        return out
    finally:
        doc.close()


def _load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in ("arial.ttf", "DejaVuSans.ttf", "segoeui.ttf"):
        try:
            return ImageFont.truetype(candidate, size=size)
        except OSError:
            continue
    return ImageFont.load_default()


def _watermark_image(image_bytes: bytes, ext: str, diag_label: str, footer_label: str) -> bytes:
    img = Image.open(io.BytesIO(image_bytes))
    orig_format = (img.format or ("PNG" if ext == "png" else "JPEG")).upper()
    base = img.convert("RGBA")
    w, h = base.size

    overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    diag_font_size = max(14, min(32, int(min(w, h) / 26)))
    diag_font = _load_font(diag_font_size)

    # Create a single rotated text tile to paste cleanly across grid
    tmp_draw = ImageDraw.Draw(overlay)
    bbox = tmp_draw.textbbox((0, 0), diag_label, font=diag_font)
    tw = max(1, bbox[2] - bbox[0] + 24)
    th = max(1, bbox[3] - bbox[1] + 16)

    tile = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
    tile_draw = ImageDraw.Draw(tile)
    tile_draw.text((12, 8), diag_label, font=diag_font, fill=(15, 118, 110, 82))
    rotated_tile = tile.rotate(30, expand=True, resample=Image.Resampling.BICUBIC)

    step_x = max(rotated_tile.width + 40, int(w * 0.45))
    step_y = max(rotated_tile.height + 40, int(h * 0.30))
    for y in range(-rotated_tile.height // 2, h, step_y):
        for x in range(-rotated_tile.width // 2, w, step_x):
            overlay.alpha_composite(rotated_tile, dest=(max(0, x), max(0, y)))

    # Bottom traceability bar
    bar_h = max(28, min(44, int(h * 0.06)))
    draw = ImageDraw.Draw(overlay)
    draw.rectangle([(0, h - bar_h), (w, h)], fill=(10, 25, 47, 175))
    footer_font = _load_font(max(10, min(15, int(bar_h * 0.45))))
    # Truncate gracefully on narrow images
    f_bbox = draw.textbbox((0, 0), footer_label, font=footer_font)
    text_w = f_bbox[2] - f_bbox[0]
    text_h = f_bbox[3] - f_bbox[1]
    tx = max(8, (w - text_w) // 2)
    ty = h - bar_h + max(4, (bar_h - text_h) // 2)
    draw.text((tx, ty), footer_label, font=footer_font, fill=(224, 242, 241, 235))

    composited = Image.alpha_composite(base, overlay)
    out = io.BytesIO()
    if orig_format in {"JPEG", "JPG"}:
        composited.convert("RGB").save(out, format="JPEG", quality=92)
    else:
        composited.save(out, format="PNG")
    return out.getvalue()


def apply_dynamic_watermark(
    file_bytes: bytes,
    filename: str,
    file_id: int,
    file_ref: str,
    recipient: dict[str, Any],
) -> dict[str, Any]:
    """Apply recipient-specific watermark when supported and persist watermark_records row."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    watermark_ref = f"WM-{secrets.token_hex(5).upper()}"
    timestamp_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    diag_label, footer_label = _build_watermark_labels(
        recipient_username=recipient["username"],
        recipient_uid=recipient["unique_uid"],
        file_ref=file_ref,
        watermark_ref=watermark_ref,
        timestamp_str=timestamp_str,
    )

    watermarked_bytes = file_bytes
    visual_applied = False
    if ext == "pdf":
        watermarked_bytes = _watermark_pdf(file_bytes, diag_label, footer_label)
        visual_applied = True
    elif ext in {"png", "jpg", "jpeg"}:
        watermarked_bytes = _watermark_image(file_bytes, ext, diag_label, footer_label)
        visual_applied = True

    db.execute(
        """
        INSERT INTO watermark_records
            (watermark_ref, file_id, recipient_id, recipient_username, recipient_uid, file_ref, watermark_text, output_filename)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            watermark_ref,
            file_id,
            recipient["id"],
            recipient["username"],
            recipient["unique_uid"],
            file_ref,
            footer_label[:255],
            filename,
        ),
    )

    return {
        "bytes": watermarked_bytes,
        "watermark_ref": watermark_ref,
        "watermark_text": footer_label,
        "visual_applied": visual_applied,
        "generated_at": timestamp_str,
    }
