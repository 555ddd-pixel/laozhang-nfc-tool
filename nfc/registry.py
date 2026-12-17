"""设备注册表：自动发现可用读卡器，按能力挑选。"""
from __future__ import annotations

import importlib
import pkgutil
from typing import Optional

from .device import Device, Capability

# 驱动模块名 -> 类名
_DRIVER_MODULES = [
    ("nfc.drivers.pn532", "PN532"),
    ("nfc.drivers.acr122u", "ACR122U"),
    ("nfc.drivers.proxmark3", "Proxmark3"),
    ("nfc.drivers.pcsc", "PCSCReader"),
    ("nfc.drivers.android_nfc", "AndroidNFC"),
    ("nfc.drivers.hid_reader", "HIDReader"),
]

_REGISTRY: dict[str, type[Device]] = {}


def register(cls: type[Device]) -> type[Device]:
    _REGISTRY[cls.name] = cls
    return cls


def load_all() -> dict[str, type[Device]]:
    """导入所有驱动模块，填充注册表。缺失依赖的驱动跳过。"""
    for mod_name, cls_name in _DRIVER_MODULES:
        try:
            mod = importlib.import_module(mod_name)
        except Exception:
            continue
        cls = getattr(mod, cls_name, None)
        if cls is not None and issubclass(cls, Device):
            _REGISTRY[cls.name] = cls
    return dict(_REGISTRY)


def available() -> dict[str, type[Device]]:
    if not _REGISTRY:
        load_all()
    return dict(_REGISTRY)


def get(name: str) -> type[Device]:
    reg = available()
    if name not in reg:
        raise KeyError(f"未知设备 {name}，可用: {sorted(reg)}")
    return reg[name]


def probe() -> list[dict]:
    """尝试连接每个驱动，返回能连上的设备清单。"""
    found = []
    for name, cls in available().items():
        try:
            dev = cls()
            ok = dev.connect()
            if ok:
                found.append({
                    "name": name,
                    "class": cls.__name__,
                    "capability": dev.capability.as_dict(),
                })
            dev.disconnect()
        except Exception as e:
            found.append({"name": name, "error": f"{type(e).__name__}: {e}"})
    return found


def pick(need: str) -> Optional[Device]:
    """挑一个具备某项能力的已连接设备。"""
    for name, cls in available().items():
        try:
            dev = cls()
            if not dev.capability.supports(need):
                continue
            if dev.connect():
                return dev
            dev.disconnect()
        except Exception:
            continue
    return None
