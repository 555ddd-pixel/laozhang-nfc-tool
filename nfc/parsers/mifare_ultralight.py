"""MIFARE Ultralight / Ultralight C 解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register


@register
class UltralightParser(Parser):
    name = "mifare_ultralight"
    matches_type = ["Ultralight"]
    matches_size = [64, 192, 1024]

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        pages = [data[i:i + 4].hex().upper() for i in range(0, len(data), 4)]
        out: dict[str, Any] = {
            "type": "MIFARE Ultralight",
            "page_count": len(pages),
            "pages": pages,
        }
        if len(data) >= 16:
            out["uid"] = data[0:3].hex().upper()
            out["bcc0"] = data[3]
            out["bcc1"] = data[8]
            out["internal"] = data[9]
            out["lock_bytes"] = data[10:12].hex().upper()
            out["otp"] = data[12:16].hex().upper()
        return out
