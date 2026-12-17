"""PN532 驱动（UART / I2C / SPI 均可，这里用 UART 串口）。"""
from __future__ import annotations

import time
from typing import Optional

from ..device import Device, Capability

try:
    import serial
except ImportError:  # 允许无 pyserial 时导入模块
    serial = None


class PN532(Device):
    name = "PN532"
    capability = Capability(
        read_uid=True,
        read_plain=True,
        read_encrypted=True,
        crack_nested=True,
        write=True,
        raw_apdu=True,
        protocols=["ISO14443A"],
    )

    def __init__(self, port: str = "COM3", baud: int = 115200):
        self.port = port
        self.baud = baud
        self.ser = None
        self._uid: Optional[str] = None

    # ---- 生命周期 ----
    def connect(self) -> bool:
        if serial is None:
            raise RuntimeError("缺少 pyserial：pip install pyserial")
        self.ser = serial.Serial(self.port, self.baud, timeout=1)
        time.sleep(0.1)
        # SAMConfiguration: normal mode, timeout 0x14, IRQ enabled
        self._cmd([0x14, 0x01, 0x14, 0x01])
        return True

    def disconnect(self) -> None:
        if self.ser:
            try:
                self.ser.close()
            finally:
                self.ser = None

    # ---- 底层帧 ----
    def _cmd(self, payload: list[int]) -> bytes:
        if self.ser is None:
            raise RuntimeError("未连接")
        length = len(payload) + 1
        frame = [0x00, 0x00, 0xFF, length & 0xFF, (256 - length) & 0xFF]
        frame += payload
        frame.append(0x00)
        self.ser.write(bytes(frame))
        time.sleep(0.05)
        return self.ser.read(128)

    @staticmethod
    def _find_d5(resp: bytes) -> Optional[bytes]:
        idx = resp.find(b"\xd5")
        return resp[idx:] if idx >= 0 else None

    # ---- 卡片发现 ----
    def poll(self) -> Optional[dict]:
        resp = self._cmd([0xD4, 0x4A, 0x01, 0x00])  # InListPassiveTarget
        body = self._find_d5(resp)
        if body is None or len(body) < 8:
            return None
        # D5 4B NbTg Tg SENS_RES(2) SEL_RES(1) NFCIDLength NFCID
        nb = body[2]
        if nb == 0:
            return None
        off = 3
        atqa = body[off:off + 2].hex().upper()
        sak = body[off + 2:off + 3].hex().upper()
        uid_len = body[off + 3]
        uid = body[off + 4:off + 4 + uid_len].hex().upper()
        self._uid = uid
        return {"uid": uid, "atqa": atqa, "sak": sak, "protocol": "ISO14443A"}

    # ---- MIFARE Classic ----
    def _auth(self, block: int, key: str, key_type: str) -> bool:
        kt = 0x60 if key_type.upper() == "A" else 0x61
        payload = [0xD4, 0x40, 0x01, kt, block] + list(bytes.fromhex(key))
        resp = self._cmd(payload)
        body = self._find_d5(resp)
        return body is not None and len(body) > 3 and body[2] == 0x00

    def read_block(self, block: int, key: Optional[str] = None,
                   key_type: str = "A") -> Optional[bytes]:
        if key is None:
            return None
        if not self._auth(block, key, key_type):
            return None
        resp = self._cmd([0xD4, 0x40, 0x01, 0x30, block])
        body = self._find_d5(resp)
        if body is None or len(body) < 3 + 16:
            return None
        if body[2] != 0x00:
            return None
        return bytes(body[3:19])

    def write_block(self, block: int, data: bytes,
                    key: Optional[str] = None, key_type: str = "A") -> bool:
        if key is None or len(data) != 16:
            return False
        if not self._auth(block, key, key_type):
            return False
        resp = self._cmd([0xD4, 0x40, 0x01, 0xA0, block] + list(data))
        body = self._find_d5(resp)
        return body is not None and len(body) > 3 and body[2] == 0x00

    def transceive(self, data: bytes) -> Optional[bytes]:
        resp = self._cmd([0xD4, 0x40, 0x01] + list(data))
        body = self._find_d5(resp)
        if body is None or len(body) < 3:
            return None
        return bytes(body[3:])

    def crack(self, method: str, **kwargs) -> Optional[str]:
        """PN532 无硬件攻击能力，只能做密钥字典探测。"""
        if method != "dictionary":
            raise NotImplementedError(
                f"PN532 不支持 {method}，请用 Proxmark3；PN532 仅支持 dictionary"
            )
        keys = kwargs.get("keys", [])
        block = kwargs.get("block", 0)
        for k in keys:
            if self._auth(block, k, "A"):
                return k.upper()
        return None
