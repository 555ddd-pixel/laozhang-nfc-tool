"""NTAG21x 解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register
from .ndef import parse_ndef_message, parse_ndef_tlv


@register
class NTAG21xParser(Parser):
    name = "ntag21x"
    matches_type = ["NTAG"]
    matches_size = [64, 144, 888]

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        pages = [data[i:i + 4].hex().upper() for i in range(0, len(data), 4)]
        out: dict[str, Any] = {
            "type": "NTAG21x",
            "page_count": len(pages),
            "pages": pages,
        }
        if len(data) >= 16:
            out["uid"] = data[0:3].hex().upper()
            out["bcc0"] = data[3]
            out["bcc1"] = data[8]
            out["internal"] = data[9]
            out["lock_bytes"] = data[10:12].hex().upper()
            out["cc"] = data[12:16].hex().upper()
        # 从页 4 起找 NDEF
        if len(data) > 16:
            tlv = parse_ndef_tlv(data[16:])
            if tlv:
                payload = bytes.fromhex(tlv["payload_hex"])
                tlv["records"] = parse_ndef_message(payload)
                out["ndef"] = tlv
        return out
