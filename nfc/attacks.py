"""密钥恢复调度：按设备能力自动选攻击路径。"""
from __future__ import annotations

from typing import Optional

from .device import Device
from .mifare import DEFAULT_KEYS, probe_default_keys


class KeyRecovery:
    def __init__(self, device: Device):
        self.device = device

    def recover(self, block: int = 0, known_block: Optional[int] = None,
                known_key: Optional[str] = None,
                target_block: Optional[int] = None) -> Optional[str]:
        """自动选路径：默认密钥 -> nested -> darkside -> hardnested。"""
        # 1. 默认密钥表（最快）
        k = probe_default_keys(self.device, block)
        if k:
            return k

        cap = self.device.capability

        # 2. nested（有已知密钥时最稳）
        if known_key is not None and cap.supports("crack_nested"):
            kb = known_block if known_block is not None else block
            tb = target_block if target_block is not None else block
            k = self.device.crack("nested", known_block=kb,
                                  known_key=known_key, target_block=tb)
            if k:
                return k

        # 3. darkside（无已知密钥）
        if cap.supports("crack_darkside"):
            k = self.device.crack("darkside", block=block)
            if k:
                return k

        # 4. hardnested（EV1 / 新卡）
        if known_key is not None and cap.supports("crack_hardnested"):
            kb = known_block if known_block is not None else block
            tb = target_block if target_block is not None else block
            k = self.device.crack("hardnested", known_block=kb,
                                  known_key=known_key, target_block=tb)
            if k:
                return k

        return None

    def dictionary(self, block: int = 0, keys: Optional[list[str]] = None) -> Optional[str]:
        """纯字典探测，任何支持 read_block 的设备都能跑。"""
        keys = keys or DEFAULT_KEYS
        for k in keys:
            try:
                if self.device.read_block(block, k, "A") is not None:
                    return k.upper()
            except Exception:
                continue
        return None
