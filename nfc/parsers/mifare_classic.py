"""MIFARE Classic 1K / 4K / Mini 解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, register
from ..mifare import decode_access_bits, parse_trailer


@register
class MifareClassicParser(Parser):
    name = "mifare_classic"
    matches_type = ["MIFARE Classic", "MIFARE Mini"]
    matches_size = [1024, 4096]
    priority = 10

    def sniff(self, data: bytes) -> bool:
        """尾块具备 Classic 结构（访问位 + 密钥）才认为可处理。"""
        if len(data) not in (1024, 4096):
            return False
        n_sectors = 16 if len(data) == 1024 else 40
        hits = 0
        for s in range(n_sectors):
            if len(data) == 1024 or s < 32:
                base = s * 64
            else:
                base = 128 * 16 + (s - 32) * 256
            trailer = data[base + 48: base + 64]
            if len(trailer) < 16:
                continue
            # 访问位典型值：FF078069 / 7F078869 等
            if trailer[6:10] in (b"\xff\x07\x80\x69", b"\x7f\x07\x88\x69",
                                 b"\xff\x07\x80\x00"):
                hits += 1
        return hits >= 1

    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        if len(data) == 1024:
            n_sectors, layout = 16, "1K"
        elif len(data) == 4096:
            n_sectors, layout = 40, "4K"
        else:
            return {"error": f"非 Classic dump 长度: {len(data)}"}

        sectors = []
        for s in range(n_sectors):
            if layout == "1K" or s < 32:
                base = s * 64
            else:
                base = 128 * 16 + (s - 32) * 256
            blocks = [data[base + i * 16: base + (i + 1) * 16] for i in range(4)]
            trailer = blocks[3]
            info = parse_trailer(trailer)
            info["sector"] = s
            info["blocks"] = [b.hex().upper() for b in blocks[:3]]
            info["is_blank"] = all(b == b"\xff" * 16 for b in blocks[:3])
            info["access_decoded"] = decode_access_bits(trailer[6:10])
            sectors.append(info)

        return {
            "type": f"MIFARE Classic {layout}",
            "sector_count": n_sectors,
            "sectors": sectors,
        }
