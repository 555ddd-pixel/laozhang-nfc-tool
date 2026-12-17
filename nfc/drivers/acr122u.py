"""ACR122U 驱动（PC/SC 通道，pyscard）。"""
from __future__ import annotations

from typing import Optional

from ..device import Device, Capability

try:
    from smartcard.System import readers as _pcsc_readers
except ImportError:
    _pcsc_readers = None


class ACR122U(Device):
    name = "ACR122U"
    capability = Capability(
        read_uid=True,
        read_plain=True,
        read_encrypted=True,
        crack_nested=True,
        write=True,
        raw_apdu=True,
        protocols=["ISO14443A", "ISO14443B"],
    )

    def __init__(self, reader_index: int = 0):
        self.reader_index = reader_index
        self.reader = None
        self.conn = None

    def connect(self) -> bool:
        if _pcsc_readers is None:
            raise RuntimeError("缺少 pyscard：pip install pyscard")
        rs = _pcsc_readers()
        if not rs:
            raise RuntimeError("未找到 PC/SC 读卡器")
        # 优先挑名字里带 ACR122 的
        chosen = None
        for r in rs:
            if "ACR122" in str(r).upper():
                chosen = r
                break
        if chosen is None:
            chosen = rs[self.reader_index]
        self.reader = chosen
        self.conn = chosen.createConnection()
        self.conn.connect()
        return True

    def disconnect(self) -> None:
        if self.conn:
            try:
                self.conn.disconnect()
            except Exception:
                pass
            self.conn = None

    def _transmit(self, apdu: list[int]) -> tuple[bytes, int, int]:
        data, sw1, sw2 = self.conn.transmit(apdu)
        return bytes(data), sw1, sw2

    def poll(self) -> Optional[dict]:
        try:
            data, sw1, sw2 = self._transmit([0xFF, 0xCA, 0x00, 0x00, 0x00])
        except Exception:
            return None
        if sw1 == 0x90 and sw2 == 0x00 and data:
            return {"uid": data.hex().upper(), "atqa": "", "sak": "",
                    "protocol": "ISO14443A"}
        return None

    def _load_key(self, key: str, slot: int = 0) -> bool:
        kb = list(bytes.fromhex(key))
        _, sw1, sw2 = self._transmit(
            [0xFF, 0x82, 0x00, slot, 0x06] + kb
        )
        return sw1 == 0x90 and sw2 == 0x00

    def _authenticate(self, block: int, key_type: str, slot: int = 0) -> bool:
        kt = 0x60 if key_type.upper() == "A" else 0x61
        _, sw1, sw2 = self._transmit(
            [0xFF, 0x86, 0x00, 0x00, 0x05, 0x01, 0x00, block, kt, slot]
        )
        return sw1 == 0x90 and sw2 == 0x00

    def read_block(self, block: int, key: Optional[str] = None,
                   key_type: str = "A") -> Optional[bytes]:
        if key is None:
            return None
        if not self._load_key(key):
            return None
        if not self._authenticate(block, key_type):
            return None
        data, sw1, sw2 = self._transmit([0xFF, 0xB0, 0x00, block, 0x10])
        return data if (sw1 == 0x90 and sw2 == 0x00) else None

    def write_block(self, block: int, data: bytes,
                    key: Optional[str] = None, key_type: str = "A") -> bool:
        if key is None or len(data) != 16:
            return False
        if not self._load_key(key):
            return False
        if not self._authenticate(block, key_type):
            return False
        _, sw1, sw2 = self._transmit([0xFF, 0xD6, 0x00, block, 0x10] + list(data))
        return sw1 == 0x90 and sw2 == 0x00

    def transceive(self, data: bytes) -> Optional[bytes]:
        d, sw1, sw2 = self._transmit(
            [0xFF, 0x00, 0x00, 0x00, len(data)] + list(data)
        )
        return d if (sw1 == 0x90 and sw2 == 0x00) else None

    def crack(self, method: str, **kwargs) -> Optional[str]:
        if method != "dictionary":
            raise NotImplementedError(
                f"ACR122U 不支持 {method}，请用 Proxmark3"
            )
        keys = kwargs.get("keys", [])
        block = kwargs.get("block", 0)
        for k in keys:
            if self.read_block(block, k, "A") is not None:
                return k.upper()
        return None
