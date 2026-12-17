"""HID iCLASS 解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register


@register
class IClassParser(Parser):
    name = "iclass"
    matches_type = ["iCLASS", "HID"]
    matches_size = [2048, 4096]

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        blocks = [data[i:i + 8].hex().upper() for i in range(0, len(data), 8)]
        out: dict[str, Any] = {
            "type": "HID iCLASS",
            "block_count": len(blocks),
            "blocks": blocks[:64],
        }
        if len(data) >= 16:
            out["csn"] = data[0:8].hex().upper()
            out["config_block"] = data[8:16].hex().upper()
        return out
