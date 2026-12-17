"""Android NFC 驱动：通过 ADB 桥接手机 NFC，只能读 UID / NDEF。"""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Optional

from ..device import Device, Capability


class AndroidNFC(Device):
    name = "AndroidNFC"
    capability = Capability(
        read_uid=True,
        read_plain=False,
        read_encrypted=False,
        protocols=["ISO14443A", "ISO14443B", "ISO15693", "FeliCa"],
    )

    def __init__(self, adb_serial: Optional[str] = None):
        self.adb_serial = adb_serial

    def _adb(self, *args: str, timeout: int = 20) -> str:
        exe = shutil.which("adb")
        if exe is None:
            raise RuntimeError("找不到 adb，请安装 Android platform-tools")
        cmd = [exe] + (["-s", self.adb_serial] if self.adb_serial else []) + list(args)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace")
        return (p.stdout or "") + (p.stderr or "")

    def connect(self) -> bool:
        out = self._adb("devices")
        return "\tdevice" in out

    def disconnect(self) -> None:
        pass

    def poll(self) -> Optional[dict]:
        """读取 logcat 中最近的 NFC 标签事件。需要手机上装一个 NFC 监听 App。"""
        out = self._adb("logcat", "-d", "-t", "200", timeout=15)
        m = re.search(r"NFC_TAG_UID[:=]\s*([0-9A-Fa-f]{8,})", out)
        if not m:
            return None
        return {"uid": m.group(1).upper(), "atqa": "", "sak": "",
                "protocol": "ISO14443A"}
