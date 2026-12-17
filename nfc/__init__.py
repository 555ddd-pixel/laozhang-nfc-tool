"""nfc-universal：统一读卡器抽象 + 卡类型解析。"""
from __future__ import annotations

__version__ = "1.0.0"

from .device import Capability, Device, DeviceError, UnsupportedOperation
from .card import Card
from .mifare import (DEFAULT_KEYS, LAYOUTS, MfDump, block_addr,
                     decode_access_bits, parse_trailer, probe_default_keys)
from .attacks import KeyRecovery

__all__ = [
    "Capability", "Device", "DeviceError", "UnsupportedOperation",
    "Card", "DEFAULT_KEYS", "LAYOUTS", "MfDump", "block_addr",
    "decode_access_bits", "parse_trailer", "probe_default_keys",
    "KeyRecovery", "__version__",
]
