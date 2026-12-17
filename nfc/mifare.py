"""MIFARE Classic 指令层：扇区布局、尾块解析、全卡 dump。"""
from __future__ import annotations

from typing import Optional

from .device import Device

LAYOUTS = {
    "MIFARE_MINI": {"sectors": 5, "blocks_per_sector": 4, "block_size": 16},
    "MIFARE_1K": {"sectors": 16, "blocks_per_sector": 4, "block_size": 16},
    "MIFARE_4K": {"sectors": 40, "blocks_per_sector": 4, "block_size": 16},
}

# 出厂默认密钥表（先跑这个，能开就不用攻击）
DEFAULT_KEYS = [
    "FFFFFFFFFFFF", "A0A1A2A3A4A5", "D3F7D3F7D3F7", "000000000000",
    "B0B1B2B3B4B5", "4D3A99C351DD", "1A982C7E459A", "AABBCCDDEEFF",
    "714C5C886E97", "587EE5F9350F", "A0478CC39091", "533CB6C723F6",
    "8FD0A4F256E9", "0000014B5C31", "B578F38A5C61", "A0A1A2A3A4A5",
    "D3F7D3F7D3F7", "000000000000", "FFFFFFFFFFFF", "123456789012",
    "A0A1A2A3A4A5", "4B791B7A5B7C", "5C8FF9990DA2", "D01AFEEB890A",
    "75CCB59C9BED", "0B4F4E3F5C6D", "2A2C2E303234", "A1B2C3D4E5F6",
    "1A2B3C4D5E6F", "9E1C3B4D5F6A", "8A1B2C3D4E5F", "7F6E5D4C3B2A",
]


def block_addr(sector: int, index: int, layout: str = "MIFARE_1K") -> int:
    """扇区 + 块序号 -> 绝对块地址。"""
    if layout == "MIFARE_1K":
        return sector * 4 + index
    if layout == "MIFARE_MINI":
        return sector * 4 + index
    if layout == "MIFARE_4K":
        if sector < 32:
            return sector * 4 + index
        # 扇区 32-39 每扇区 16 块，起始块地址 128
        return 128 + (sector - 32) * 16 + index
    raise ValueError(f"未知布局 {layout}")


def parse_trailer(block16: bytes) -> dict:
    """尾块解析：KeyA(6) + AccessBits(4) + GPB(1) + KeyB(6)。"""
    if len(block16) != 16:
        raise ValueError("尾块必须是 16 字节")
    return {
        "keyA": block16[0:6].hex().upper(),
        "access_bits": block16[6:10].hex().upper(),
        "gpb": block16[10],
        "keyB": block16[10:16].hex().upper(),
    }


def decode_access_bits(ab: bytes) -> dict:
    """把 4 字节访问位解成每块的 C1C2C3 与权限描述。"""
    if len(ab) != 4:
        return {}
    b6, b7, b8 = ab[0], ab[1], ab[2]
    # 标准位布局
    c1 = [(b7 >> 4) & 1, (b7 >> 0) & 1, (b8 >> 4) & 1, (b8 >> 0) & 1]
    c2 = [(b7 >> 5) & 1, (b7 >> 1) & 1, (b8 >> 5) & 1, (b8 >> 1) & 1]
    c3 = [(b7 >> 6) & 1, (b7 >> 2) & 1, (b8 >> 6) & 1, (b8 >> 2) & 1]
    out = {}
    for i in range(4):
        out[f"block{i}"] = {"C1": c1[i], "C2": c2[i], "C3": c3[i]}
    return out


class MfDump:
    """全卡 dump：按扇区读，记录密钥与数据。"""

    def __init__(self, device: Device):
        self.device = device
        self.sectors: dict[int, dict] = {}

    def full_dump(self, keys: dict[int, tuple[Optional[str], Optional[str]]],
                  layout: str = "MIFARE_1K") -> dict[int, dict]:
        n_sectors = LAYOUTS[layout]["sectors"]
        for sector in range(n_sectors):
            keyA, keyB = keys.get(sector, (None, None))
            if not keyA:
                continue
            blocks: list[Optional[bytes]] = []
            for i in range(4):
                blk = block_addr(sector, i, layout)
                if i == 3:
                    blocks.append(None)  # 尾块单独处理
                    continue
                data = self.device.read_block(blk, keyA, "A")
                blocks.append(data)
            trailer = self.device.read_block(block_addr(sector, 3, layout), keyA, "A")
            self.sectors[sector] = {
                "keyA": keyA,
                "keyB": keyB,
                "blocks": blocks,
                "trailer": trailer,
            }
        return self.sectors

    def to_bin(self, layout: str = "MIFARE_1K") -> bytes:
        """拼成标准 .bin dump（1K=1024 字节，4K=4096 字节）。"""
        n_sectors = LAYOUTS[layout]["sectors"]
        total = n_sectors * 64 if layout != "MIFARE_4K" else 4096
        buf = bytearray(b"\xff" * total)
        for sector, info in self.sectors.items():
            base = sector * 64 if layout != "MIFARE_4K" or sector < 32 else 128 * 16 + (sector - 32) * 256
            for i, blk in enumerate(info["blocks"]):
                if blk:
                    buf[base + i * 16: base + (i + 1) * 16] = blk
            if info.get("trailer"):
                buf[base + 48: base + 64] = info["trailer"]
        return bytes(buf)


def probe_default_keys(device: Device, block: int = 0) -> Optional[str]:
    """用默认密钥表探测，返回第一个能开该块的密钥。"""
    for k in DEFAULT_KEYS:
        try:
            if device.read_block(block, k, "A") is not None:
                return k
        except Exception:
            continue
    return None
