"""NDEF 解析器：从扇区 0 块 1 起解析 NDEF TLV。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register


def parse_ndef_tlv(data: bytes) -> Optional[dict]:
    """解析 NDEF TLV 结构（0x03 开头）。"""
    if not data or data[0] != 0x03:
        return None
    length = data[1]
    if length == 0xFF:
        if len(data) < 4:
            return None
        length = (data[2] << 8) | data[3]
        payload = data[4:4 + length]
    else:
        payload = data[2:2 + length]
    return {"ndef_length": length, "payload_hex": payload.hex().upper()}


def parse_ndef_message(payload: bytes) -> list[dict]:
    """解析 NDEF 消息里的记录。"""
    records = []
    i = 0
    while i < len(payload):
        header = payload[i]
        i += 1
        if header == 0xFE:
            break
        tnf = header & 0x07
        type_len = payload[i] if i < len(payload) else 0
        i += 1
        payload_len = payload[i] if i < len(payload) else 0
        i += 1
        type_field = payload[i:i + type_len]
        i += type_len
        payload_field = payload[i:i + payload_len]
        i += payload_len
        records.append({
            "tnf": tnf,
            "type": type_field.decode("ascii", errors="replace"),
            "payload_hex": payload_field.hex().upper(),
            "payload_text": payload_field.decode("utf-8", errors="replace"),
        })
    return records


@register
class NDEFParser(Parser):
    name = "ndef"
    matches_type = ["NDEF", "Ultralight", "NTAG"]
    priority = 100

    def sniff(self, data: bytes) -> bool:
        """数据里存在合法 NDEF TLV 就认为可处理。"""
        for off in (16, 0, 4):
            if off < len(data) and parse_ndef_tlv(data[off:]) is not None:
                return True
        return False

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        # 尝试从块 1（偏移 16）开始找 NDEF TLV
        for off in (16, 0, 4):
            if off < len(data):
                tlv = parse_ndef_tlv(data[off:])
                if tlv:
                    payload = bytes.fromhex(tlv["payload_hex"])
                    tlv["records"] = parse_ndef_message(payload)
                    return {"type": "NDEF", **tlv}
        return {"type": "NDEF", "error": "未找到 NDEF TLV"}
