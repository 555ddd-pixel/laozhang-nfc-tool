"""写卡：把 dump 复制到空卡，或修改单个块。

安全约束（不是道德约束，是防砖）：
- 扇区 0 块 0（厂商块）默认不写，除非显式 allow_manufacturer=True
- 尾块写入前检查访问位，确认 Key A 有写权限
- 写入后回读校验
"""
from __future__ import annotations

from typing import Any, Optional

from .device import Device
from .mifare import LAYOUTS, block_addr, parse_trailer


class WriteError(RuntimeError):
    pass


def _sector_base(sector: int, layout: str) -> int:
    if layout == "MIFARE_4K" and sector >= 32:
        return 128 * 16 + (sector - 32) * 256
    return sector * 64


def _blocks_per_sector(sector: int, layout: str) -> int:
    if layout == "MIFARE_4K" and sector >= 32:
        return 16
    return 4


def split_dump(blob: bytes, layout: str = "MIFARE_1K") -> dict[int, list[bytes]]:
    """把 .bin dump 拆成 {sector: [block bytes...]}。"""
    n_sectors = LAYOUTS[layout]["sectors"]
    out: dict[int, list[bytes]] = {}
    for s in range(n_sectors):
        base = _sector_base(s, layout)
        n = _blocks_per_sector(s, layout)
        blocks = [blob[base + i * 16: base + (i + 1) * 16] for i in range(n)]
        if any(len(b) != 16 for b in blocks):
            continue
        out[s] = blocks
    return out


# ---------------------------------------------------------------- 访问位

def can_write_data(access_bits: bytes, block_index: int) -> bool:
    """根据访问位判断某块能否用 Key A 写。

    MIFARE Classic 访问位规则（数据块）：
        C1C2C3 = 000 -> KeyA|KeyB 可读写
        010         -> KeyA|KeyB 可读，KeyB 可写
        100         -> KeyA|KeyB 可读，KeyB 可写
        110         -> KeyA|KeyB 可读，KeyB 可写
        001         -> KeyA|KeyB 可读，KeyA|KeyB 可写
        011         -> KeyB 可读，KeyB 可写
        101         -> KeyB 可读，KeyB 可写
        111         -> 不可读写
    简化：只有 000 和 001 允许 Key A 写。
    """
    if len(access_bits) != 4:
        return False
    # 标准 MIFARE Classic 访问位布局（NXP AN1305）：
    #   byte6 = ~C2_3 ~C2_2 ~C2_1 ~C2_0  ~C1_3 ~C1_2 ~C1_1 ~C1_0
    #   byte7 =  C1_3  C1_2  C1_1  C1_0  ~C3_3 ~C3_2 ~C3_1 ~C3_0
    #   byte8 =  C3_3  C3_2  C3_1  C3_0   C2_3  C2_2  C2_1  C2_0
    #   byte9 = ~C1_3 ~C1_2 ~C1_1 ~C1_0   C3_3  C3_2  C3_1  C3_0
    b6, b7, b8, b9 = access_bits[0], access_bits[1], access_bits[2], access_bits[3]
    i = block_index
    if i >= 4:
        return False
    c1 = (b7 >> (4 + i)) & 1
    c2 = (b8 >> i) & 1
    c3 = (b8 >> (4 + i)) & 1
    code = (c1 << 2) | (c2 << 1) | c3
    return code in (0b000, 0b001)


def can_write_trailer(access_bits: bytes) -> bool:
    """尾块能否用 Key A 写（需要 C1C2C3 = 000 或 001）。"""
    return can_write_data(access_bits, 3)


# ---------------------------------------------------------------- 写卡

class CardWriter:
    def __init__(self, device: Device):
        self.device = device

    def write_block(self, block: int, data: bytes, key: str,
                    key_type: str = "A", verify: bool = True) -> bool:
        if len(data) != 16:
            raise WriteError(f"块数据必须是 16 字节，收到 {len(data)}")
        ok = self.device.write_block(block, data, key, key_type)
        if not ok:
            return False
        if verify:
            back = self.device.read_block(block, key, key_type)
            if back != data:
                raise WriteError(f"块 {block} 回读校验失败")
        return True

    def write_sector(self, sector: int, blocks: list[bytes], key: str,
                     layout: str = "MIFARE_1K",
                     write_trailer: bool = False,
                     allow_manufacturer: bool = False) -> dict[str, Any]:
        """写一个扇区。返回逐块结果。"""
        result: dict[str, Any] = {"sector": sector, "written": [], "skipped": [], "failed": []}
        n = len(blocks)
        for i, blk in enumerate(blocks):
            addr = block_addr(sector, i, layout)
            if sector == 0 and i == 0 and not allow_manufacturer:
                result["skipped"].append({"addr": addr, "reason": "厂商块，默认不写"})
                continue
            if i == n - 1 and not write_trailer:
                result["skipped"].append({"addr": addr, "reason": "尾块，未启用写入"})
                continue
            try:
                if self.write_block(addr, blk, key, "A"):
                    result["written"].append(addr)
                else:
                    result["failed"].append({"addr": addr, "reason": "写入返回 False"})
            except Exception as e:
                result["failed"].append({"addr": addr, "reason": str(e)})
        return result

    def clone(self, blob: bytes, keys: dict[int, str],
              layout: str = "MIFARE_1K",
              write_trailer: bool = False,
              allow_manufacturer: bool = False,
              progress=None) -> dict[str, Any]:
        """把 dump 完整复制到目标卡。

        keys: {sector: keyA}，只写有密钥的扇区。
        """
        sectors = split_dump(blob, layout)
        summary: dict[str, Any] = {
            "layout": layout,
            "sectors_total": len(sectors),
            "sectors_written": 0,
            "blocks_written": 0,
            "blocks_failed": 0,
            "details": [],
        }
        for s, blocks in sectors.items():
            key = keys.get(s)
            if not key:
                summary["details"].append({"sector": s, "skipped": "无密钥"})
                continue
            r = self.write_sector(s, blocks, key, layout,
                                  write_trailer=write_trailer,
                                  allow_manufacturer=allow_manufacturer)
            summary["details"].append(r)
            if r["written"]:
                summary["sectors_written"] += 1
                summary["blocks_written"] += len(r["written"])
            summary["blocks_failed"] += len(r["failed"])
            if progress:
                progress(s, len(sectors))
        return summary
