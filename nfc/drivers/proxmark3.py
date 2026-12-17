"""Proxmark3 驱动：唯一能做 darkside / nested / hardnested 的设备。"""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Optional

from ..device import Device, Capability


class Proxmark3(Device):
    name = "Proxmark3"
    capability = Capability(
        read_uid=True,
        read_plain=True,
        read_encrypted=True,
        crack_darkside=True,
        crack_nested=True,
        crack_hardnested=True,
        write=True,
        emulate=True,
        sniff=True,
        raw_apdu=True,
        protocols=["ISO14443A", "ISO14443B", "ISO15693", "FeliCa"],
    )

    def __init__(self, port: str = "COM5", binary: str = "pm3"):
        self.port = port
        self.binary = binary

    # ---- 生命周期 ----
    def connect(self) -> bool:
        exe = shutil.which(self.binary)
        if exe is None:
            raise RuntimeError(
                f"找不到 {self.binary}，请安装 Proxmark3 客户端并加入 PATH"
            )
        out = self._run("hw version", timeout=20)
        return ("Proxmark" in out) or ("pm3" in out.lower()) or ("iceman" in out.lower())

    def disconnect(self) -> None:
        pass

    # ---- 命令执行 ----
    def _run(self, cmd: str, timeout: int = 60) -> str:
        try:
            p = subprocess.run(
                [self.binary, "--port", self.port, "-c", cmd],
                capture_output=True, text=True, timeout=timeout,
                errors="replace",
            )
            return (p.stdout or "") + (p.stderr or "")
        except subprocess.TimeoutExpired:
            return ""

    # ---- 卡片发现 ----
    def poll(self) -> Optional[dict]:
        out = self._run("hf 14a search", timeout=30)
        m = re.search(r"UID:\s*([0-9A-Fa-f ]+)", out)
        if not m:
            return None
        uid = m.group(1).replace(" ", "").upper()
        atqa = re.search(r"ATQA:\s*([0-9A-Fa-f ]+)", out)
        sak = re.search(r"SAK:\s*([0-9A-Fa-f ]+)", out)
        return {
            "uid": uid,
            "atqa": atqa.group(1).replace(" ", "").upper() if atqa else "",
            "sak": sak.group(1).replace(" ", "").upper() if sak else "",
            "protocol": "ISO14443A",
        }

    # ---- 块读写 ----
    def read_block(self, block: int, key: Optional[str] = None,
                   key_type: str = "A") -> Optional[bytes]:
        if key is None:
            return None
        kt = "A" if key_type.upper() == "A" else "B"
        out = self._run(f"hf mf rdbl --blk {block} -{kt} --key {key}")
        m = re.search(r"data:\s*([0-9A-Fa-f ]{32})", out)
        if not m:
            return None
        return bytes.fromhex(m.group(1).replace(" ", ""))

    def write_block(self, block: int, data: bytes,
                    key: Optional[str] = None, key_type: str = "A") -> bool:
        if key is None or len(data) != 16:
            return False
        kt = "A" if key_type.upper() == "A" else "B"
        hexdata = data.hex().upper()
        out = self._run(
            f"hf mf wrbl --blk {block} -{kt} --key {key} --data {hexdata}"
        )
        return ("isOk" in out) or ("OK" in out and "fail" not in out.lower())

    # ---- 密钥恢复 ----
    def crack(self, method: str, **kw) -> Optional[str]:
        if method == "darkside":
            cmd = f"hf mf darkside -b {kw.get('block', 0)}"
            timeout = 180
        elif method == "nested":
            cmd = (
                f"hf mf nested --1k --blk {kw['known_block']} -a "
                f"--key {kw['known_key']} --tblk {kw['target_block']}"
            )
            timeout = 300
        elif method == "hardnested":
            cmd = (
                f"hf mf hardnested --blk {kw['known_block']} -a "
                f"--key {kw['known_key']} --tblk {kw['target_block']} --threads 4"
            )
            timeout = 3600
        elif method == "dictionary":
            keys = kw.get("keys", [])
            block = kw.get("block", 0)
            for k in keys:
                if self.read_block(block, k, "A") is not None:
                    return k.upper()
            return None
        else:
            raise ValueError(f"未知攻击方法 {method}")

        out = self._run(cmd, timeout=timeout)
        m = re.search(r"key\s*(?:A|B)?\s*[:=]\s*([0-9A-Fa-f]{12})", out)
        if m:
            return m.group(1).upper()
        # 有些版本输出 "Found Key: A [A0A1A2A3A4A5]"
        m = re.search(r"Found Key:\s*[AB]\s*\[([0-9A-Fa-f]{12})\]", out)
        return m.group(1).upper() if m else None

    # ---- 原始收发 ----
    def transceive(self, data: bytes) -> Optional[bytes]:
        hexdata = data.hex().upper()
        out = self._run(f"hf 14a raw -s -c {hexdata}")
        m = re.search(r"received\s*([0-9A-Fa-f ]+)", out)
        if not m:
            return None
        return bytes.fromhex(m.group(1).replace(" ", ""))
