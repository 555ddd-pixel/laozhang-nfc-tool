"""离线自测：不接硬件，验证解析器、布局、访问位、NDEF。"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nfc.card import Card
from nfc.mifare import block_addr, decode_access_bits, parse_trailer
from nfc.parsers import auto_parse


def make_blank_1k() -> bytes:
    buf = bytearray(b"\xff" * 1024)
    for s in range(16):
        base = s * 64
        buf[base + 48: base + 54] = bytes.fromhex("A0A1A2A3A4A5")
        buf[base + 54: base + 58] = bytes.fromhex("FF078069")
        buf[base + 58: base + 64] = bytes.fromhex("A0A1A2A3A4A5")
    return bytes(buf)


def test_block_addr():
    assert block_addr(0, 0) == 0
    assert block_addr(1, 0) == 4
    assert block_addr(15, 3) == 63
    assert block_addr(32, 0, "MIFARE_4K") == 128
    # 4K: 扇区 32..39 每扇区 16 块，起始 128；扇区 39 块 3 = 128 + 7*16 + 3 = 243
    assert block_addr(39, 3, "MIFARE_4K") == 243
    assert block_addr(39, 15, "MIFARE_4K") == 255
    print("block_addr OK")


def test_trailer():
    t = parse_trailer(bytes.fromhex("A0A1A2A3A4A5FF078069A0A1A2A3A4A5"))
    assert t["keyA"] == "A0A1A2A3A4A5"
    assert t["keyB"] == "A0A1A2A3A4A5"
    assert t["access_bits"] == "FF078069"
    print("parse_trailer OK")


def test_access_bits():
    d = decode_access_bits(bytes.fromhex("FF078069"))
    assert set(d) == {"block0", "block1", "block2", "block3"}
    print("decode_access_bits OK", d["block0"])


def test_classic_parse():
    data = make_blank_1k()
    r = auto_parse(data)
    assert r["type"] == "MIFARE Classic 1K", r
    assert r["sector_count"] == 16
    assert r["sectors"][0]["keyA"] == "A0A1A2A3A4A5"
    print("classic parse OK")


def test_ndef_parse():
    # 构造一个 NDEF TLV 放在块 1
    payload = bytes.fromhex("D1010A550470686f6e652e636f6d")
    tlv = bytes([0x03, len(payload)]) + payload
    data = bytearray(b"\xff" * 1024)
    data[16:16 + len(tlv)] = tlv
    r = auto_parse(bytes(data))
    assert r["type"] == "NDEF", r
    assert r["ndef_length"] == len(payload)
    print("ndef parse OK", r["records"][0]["payload_text"])


def test_card_classify():
    c = Card.from_poll({"uid": "11223344", "atqa": "0004", "sak": "08"})
    assert c.card_type == "MIFARE Classic 1K", c.card_type
    assert c.sector_count() == 16
    c2 = Card.from_poll({"uid": "11223344556677", "atqa": "0344", "sak": "20"})
    assert "DESFire" in c2.card_type or "Plus" in c2.card_type
    print("card classify OK")


def test_em4100():
    r = auto_parse(bytes.fromhex("0102030405"))
    assert r["type"] == "EM4100", r
    print("em4100 OK", r["uid"])


if __name__ == "__main__":
    test_block_addr()
    test_trailer()
    test_access_bits()
    test_classic_parse()
    test_ndef_parse()
    test_card_classify()
    test_em4100()
    print("\n全部离线测试通过")
