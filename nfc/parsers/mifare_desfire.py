"""MIFARE DESFire 解析器：文件系统结构（非扇区）。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register


@register
class DesfireParser(Parser):
    name = "mifare_desfire"
    matches_type = ["DESFire", "MIFARE Plus"]
    matches_size = []

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        """DESFire 不是扇区结构，dump 通常是原始 APDU 响应序列。
        这里解析常见的 GetCardUID / GetVersion 响应。"""
        out: dict[str, Any] = {"type": "MIFARE DESFire"}
        if len(data) >= 7 and data[0] == 0xAF:
            out["uid"] = data[1:8].hex().upper()
        if len(data) >= 28 and data[0] == 0xAF:
            out["hw_vendor"] = data[1]
            out["hw_type"] = data[2]
            out["hw_subtype"] = data[3]
            out["hw_major"] = data[4]
            out["hw_minor"] = data[5]
            out["hw_storage"] = data[6]
            out["sw_vendor"] = data[7]
            out["sw_type"] = data[8]
            out["sw_subtype"] = data[9]
            out["sw_major"] = data[10]
            out["sw_minor"] = data[11]
            out["sw_storage"] = data[12]
            out["sw_protocol"] = data[13]
        out["note"] = "DESFire 密钥在卡内安全元件，无法离线破解，只能走应用层"
        return out
