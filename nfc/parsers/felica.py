"""FeliCa 解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register


@register
class FelicaParser(Parser):
    name = "felica"
    matches_type = ["FeliCa", "NFC-F"]
    matches_size = []

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        out: dict[str, Any] = {"type": "FeliCa"}
        if len(data) >= 8:
            out["idm"] = data[0:8].hex().upper()
        if len(data) >= 16:
            out["pmm"] = data[8:16].hex().upper()
        if len(data) >= 18:
            out["system_code"] = data[16:18].hex().upper()
        out["blocks"] = [data[i:i + 16].hex().upper()
                         for i in range(0, len(data), 16)]
        return out
