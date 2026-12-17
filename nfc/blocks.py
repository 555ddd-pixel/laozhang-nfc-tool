"""块级明细解析：把每个 16 字节块拆成可读字段，并尝试识别金额。

金额识别策略（按置信度从高到低）：
1. MIFARE Value Block —— 标准格式，带反码校验，识别率 100%
2. 常见厂商格式启发式 —— 4 字节小端/大端整数，配合上下文关键词
3. 无法识别时原样给出 hex + ASCII
"""
from __future__ import annotations

import struct
from typing import Any, Optional

# ---------------------------------------------------------------- Value Block

def decode_value_block(block: bytes) -> Optional[dict]:
    """MIFARE Classic 标准 Value Block。

    布局（16 字节）：
        [0:4]   value (小端 int32)
        [4:8]   ~value (按位取反)
        [8:12]  value (重复)
        [12]    addr
        [13]    ~addr
        [14]    addr
        [15]    ~addr
    校验通过才认为是 Value Block。
    """
    if len(block) != 16:
        return None
    v1 = struct.unpack("<i", block[0:4])[0]
    v2 = struct.unpack("<i", block[4:8])[0]
    v3 = struct.unpack("<i", block[8:12])[0]
    if v1 != v3:
        return None
    if v2 != ~v1:
        return None
    addr = block[12]
    if block[13] != (~addr & 0xFF) or block[14] != addr or block[15] != (~addr & 0xFF):
        return None
    return {
        "kind": "value_block",
        "value": v1,
        "addr": addr,
        "confidence": 1.0,
    }


def encode_value_block(value: int, addr: int = 0) -> bytes:
    """把金额编码成标准 Value Block。"""
    v = struct.pack("<i", value)
    nv = struct.pack("<i", ~value)
    a = addr & 0xFF
    na = (~a) & 0xFF
    return v + nv + v + bytes([a, na, a, na])


# ---------------------------------------------------------------- 启发式金额

# 金额字段常见的位置与宽度（字节偏移, 宽度, 字节序）
_HEURISTIC_SLOTS = [
    (0, 4, "little"), (0, 4, "big"),
    (4, 4, "little"), (4, 4, "big"),
    (8, 4, "little"), (8, 4, "big"),
    (0, 2, "little"), (0, 2, "big"),
    (2, 2, "little"), (2, 2, "big"),
    (4, 2, "little"), (4, 2, "big"),
    (6, 2, "little"), (6, 2, "big"),
]

# 金额合理区间（分）
_MIN_CENTS = 1
_MAX_CENTS = 10_000_000  # 10 万元


def guess_amount(block: bytes) -> Optional[dict]:
    """启发式猜金额。返回候选列表里置信度最高的一个。"""
    if len(block) != 16:
        return None
    if all(b == 0xFF for b in block) or all(b == 0x00 for b in block):
        return None

    cands: list[dict] = []
    for off, width, endian in _HEURISTIC_SLOTS:
        raw = block[off:off + width]
        if len(raw) != width:
            continue
        if all(b == 0xFF for b in raw) or all(b == 0x00 for b in raw):
            continue
        val = int.from_bytes(raw, endian, signed=False)
        if not (_MIN_CENTS <= val <= _MAX_CENTS):
            continue
        # 排除明显是 ASCII 的情况
        if all(0x20 <= b < 0x7F for b in raw):
            continue
        # 反码配对加分（很多厂商用 value + ~value 布局）
        score = 0.35
        if width == 4:
            other_off = off + 4 if off + 4 <= 12 else off - 4
            if 0 <= other_off <= 12:
                other = int.from_bytes(block[other_off:other_off + 4], endian, signed=False)
                if other == (~val & 0xFFFFFFFF):
                    score += 0.45
                elif other == val:
                    score += 0.25
        # 小端更常见
        if endian == "little":
            score += 0.05
        cands.append({
            "kind": "amount_guess",
            "offset": off,
            "width": width,
            "endian": endian,
            "raw_value": val,
            "amount": round(val / 100.0, 2),
            "confidence": round(min(score, 0.95), 2),
        })

    if not cands:
        return None
    cands.sort(key=lambda c: c["confidence"], reverse=True)
    return cands[0]


# ---------------------------------------------------------------- ASCII

def ascii_preview(block: bytes) -> str:
    return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in block)


# ---------------------------------------------------------------- 主入口

def describe_block(block: bytes, block_addr: int = -1,
                   is_trailer: bool = False) -> dict[str, Any]:
    """把一个块描述成结构化字典。"""
    if block is None:
        return {"addr": block_addr, "error": "读取失败"}

    out: dict[str, Any] = {
        "addr": block_addr,
        "hex": block.hex().upper(),
        "ascii": ascii_preview(block),
        "is_blank": all(b == 0xFF for b in block) or all(b == 0x00 for b in block),
        "is_trailer": is_trailer,
    }

    if is_trailer:
        out["kind"] = "trailer"
        out["keyA"] = block[0:6].hex().upper()
        out["access_bits"] = block[6:10].hex().upper()
        out["gpb"] = block[10]
        out["keyB"] = block[10:16].hex().upper()
        return out

    vb = decode_value_block(block)
    if vb:
        out.update(vb)
        out["amount"] = round(vb["value"] / 100.0, 2)
        return out

    amt = guess_amount(block)
    if amt:
        out.update(amt)
        return out

    out["kind"] = "data"
    return out


def describe_sector(blocks: list[bytes], sector: int,
                    layout: str = "MIFARE_1K") -> list[dict]:
    """描述一个扇区的全部块。blocks 长度 4（1K/4K 前 32 扇区）或 16（4K 后 8 扇区）。"""
    from .mifare import block_addr

    out = []
    n = len(blocks)
    for i, blk in enumerate(blocks):
        addr = block_addr(sector, i, layout)
        out.append(describe_block(blk, addr, is_trailer=(i == n - 1)))
    return out


def summarize_amounts(blocks_desc: list[dict]) -> list[dict]:
    """从块描述里挑出所有金额候选。"""
    return [b for b in blocks_desc if b.get("kind") in ("value_block", "amount_guess")]
