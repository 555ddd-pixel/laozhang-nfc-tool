"""设备抽象层：所有读卡器实现同一套接口，用能力位图声明自己会什么。"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Capability:
    """设备能力位图。上层按能力调度，不按设备名分支。"""
    read_uid: bool = False
    read_plain: bool = False
    read_encrypted: bool = False
    crack_darkside: bool = False
    crack_nested: bool = False
    crack_hardnested: bool = False
    write: bool = False
    emulate: bool = False
    sniff: bool = False
    raw_apdu: bool = False
    protocols: list[str] = field(default_factory=list)

    def supports(self, what: str) -> bool:
        return bool(getattr(self, what, False))

    def as_dict(self) -> dict[str, Any]:
        return {
            "read_uid": self.read_uid,
            "read_plain": self.read_plain,
            "read_encrypted": self.read_encrypted,
            "crack_darkside": self.crack_darkside,
            "crack_nested": self.crack_nested,
            "crack_hardnested": self.crack_hardnested,
            "write": self.write,
            "emulate": self.emulate,
            "sniff": self.sniff,
            "raw_apdu": self.raw_apdu,
            "protocols": list(self.protocols),
        }


class DeviceError(RuntimeError):
    pass


class UnsupportedOperation(DeviceError):
    pass


class Device(ABC):
    name: str = "generic"
    capability: Capability = Capability()

    # ---- 生命周期 ----
    @abstractmethod
    def connect(self) -> bool:
        ...

    @abstractmethod
    def disconnect(self) -> None:
        ...

    # ---- 卡片发现 ----
    @abstractmethod
    def poll(self) -> Optional[dict]:
        """轮询一次，返回 {'uid','atqa','sak','protocol'} 或 None。"""
        ...

    # ---- MIFARE Classic 块操作 ----
    def read_block(self, block: int, key: Optional[str] = None,
                   key_type: str = "A") -> Optional[bytes]:
        raise UnsupportedOperation(f"{self.name} 不支持 read_block")

    def write_block(self, block: int, data: bytes,
                    key: Optional[str] = None, key_type: str = "A") -> bool:
        raise UnsupportedOperation(f"{self.name} 不支持 write_block")

    # ---- 原始收发 ----
    def transceive(self, data: bytes) -> Optional[bytes]:
        raise UnsupportedOperation(f"{self.name} 不支持 transceive")

    # ---- 密钥恢复 ----
    def crack(self, method: str, **kwargs) -> Optional[str]:
        raise UnsupportedOperation(f"{self.name} 不支持 {method}")

    # ---- 上下文管理 ----
    def __enter__(self) -> "Device":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.disconnect()

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name}>"
