"""统一卡片对象：把不同读卡器返回的异构数据归一化。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# SAK -> 卡类型推断
SAK_MAP = {
    "04": "MIFARE Classic 1K",
    "08": "MIFARE Classic 1K",
    "18": "MIFARE Classic 4K",
    "09": "MIFARE Mini",
    "20": "MIFARE Plus / DESFire",
    "28": "MIFARE Classic 1K (EV1)",
    "38": "MIFARE Classic 4K (EV1)",
    "00": "MIFARE Ultralight / NTAG",
    "44": "MIFARE Ultralight C",
    "03": "MIFARE Ultralight",
}

ATQA_MAP = {
    "0004": "MIFARE Classic 1K",
    "0002": "MIFARE Classic 1K",
    "0008": "MIFARE Classic 4K",
    "0044": "MIFARE Ultralight",
    "0042": "MIFARE Ultralight",
    "0344": "MIFARE DESFire",
    "0342": "MIFARE DESFire",
    "0003": "MIFARE Ultralight",
}


@dataclass
class Card:
    uid: str = ""
    atqa: str = ""
    sak: str = ""
    protocol: str = "ISO14443A"
    card_type: str = "unknown"
    sectors: dict[int, dict] = field(default_factory=dict)
    raw: Optional[bytes] = None

    def classify(self) -> str:
        """根据 SAK/ATQA 推断卡类型。"""
        sak = (self.sak or "").upper().zfill(2)
        atqa = (self.atqa or "").upper().zfill(4)
        if sak in SAK_MAP:
            self.card_type = SAK_MAP[sak]
        elif atqa in ATQA_MAP:
            self.card_type = ATQA_MAP[atqa]
        elif self.uid and len(self.uid) == 8:
            self.card_type = "ISO14443A (4-byte UID)"
        elif self.uid and len(self.uid) == 14:
            self.card_type = "ISO14443A (7-byte UID)"
        else:
            self.card_type = "unknown"
        return self.card_type

    def is_classic(self) -> bool:
        return "Classic" in self.card_type or "Mini" in self.card_type

    def is_ev1(self) -> bool:
        return "EV1" in self.card_type

    def sector_count(self) -> int:
        if "4K" in self.card_type:
            return 40
        if "Mini" in self.card_type:
            return 5
        return 16

    def to_dict(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "atqa": self.atqa,
            "sak": self.sak,
            "protocol": self.protocol,
            "card_type": self.card_type,
            "sector_count": self.sector_count(),
            "sectors": {str(k): v for k, v in self.sectors.items()},
        }

    @classmethod
    def from_poll(cls, info: dict) -> "Card":
        c = cls(
            uid=info.get("uid", ""),
            atqa=info.get("atqa", ""),
            sak=info.get("sak", ""),
            protocol=info.get("protocol", "ISO14443A"),
        )
        c.classify()
        return c
