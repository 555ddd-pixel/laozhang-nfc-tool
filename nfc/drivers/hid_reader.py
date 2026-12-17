"""HID 键盘模拟读卡器驱动：只能读 UID（读卡器把 UID 当键盘输入打出来）。"""
from __future__ import annotations

import re
import sys
from typing import Optional

from ..device import Device, Capability


class HIDReader(Device):
    name = "HIDReader"
    capability = Capability(
        read_uid=True,
        protocols=["ISO14443A", "EM4100"],
    )

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._buf: list[str] = []

    def connect(self) -> bool:
        # 键盘模拟读卡器不需要连接，直接读 stdin
        return True

    def disconnect(self) -> None:
        pass

    def poll(self) -> Optional[dict]:
        """从 stdin 读一行，提取其中的十六进制 UID。"""
        try:
            line = sys.stdin.readline()
        except Exception:
            return None
        if not line:
            return None
        m = re.search(r"([0-9A-Fa-f]{8,20})", line)
        if not m:
            return None
        return {"uid": m.group(1).upper(), "atqa": "", "sak": "",
                "protocol": "ISO14443A"}
