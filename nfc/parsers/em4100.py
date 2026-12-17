"""EM4100 / EM4102 (125kHz ID 卡) 解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register


@register
class EM4100Parser(Parser):
    name = "em4100"
    matches_type = ["EM4100", "EM4102", "ID card"]
    matches_size = [5, 10]

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        if len(data) == 5:
            uid = data.hex().upper()
        elif len(data) == 10:
            uid = data[0:5].hex().upper()
        else:
            uid = data.hex().upper()
        return {
            "type": "EM4100",
            "uid": uid,
            "uid_decimal": int(uid, 16) if uid else 0,
            "note": "EM4100 只有 UID，无扇区结构",
        }
