"""解析器基类与注册表。"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional


class Parser(ABC):
    """卡类型解析器基类。

    匹配优先级：
      1. 显式 card_type 关键词命中（matches_type）
      2. 内容嗅探命中（sniff 返回 True）
      3. 数据长度命中（matches_size）

    同一优先级内按 priority 从大到小排序，priority 越大越先尝试。
    """

    name: str = "base"
    # 匹配条件：卡类型关键词 / 数据长度
    matches_type: list[str] = []
    matches_size: list[int] = []
    priority: int = 0

    @abstractmethod
    def parse(self, data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
        ...

    def sniff(self, data: bytes) -> bool:
        """内容嗅探：数据本身是否具备本格式的强特征。

        默认不做嗅探。子类可覆写，用于在长度相同的情况下区分格式
        （例如 1024 字节既可能是 Classic dump 也可能是 NDEF 卡）。
        """
        return False

    def can_handle(self, data: bytes, card: Optional[dict] = None) -> bool:
        if card:
            ct = (card.get("card_type") or "").lower()
            for kw in self.matches_type:
                if kw.lower() in ct:
                    return True
        if self.sniff(data):
            return True
        if len(data) in self.matches_size:
            return True
        return False

    def match_rank(self, data: bytes, card: Optional[dict] = None) -> int:
        """返回匹配强度，0 表示不匹配。数值越大越优先。"""
        if card:
            ct = (card.get("card_type") or "").lower()
            for kw in self.matches_type:
                if kw.lower() in ct:
                    return 3000 + self.priority
        if self.sniff(data):
            return 2000 + self.priority
        if len(data) in self.matches_size:
            return 1000 + self.priority
        return 0


_REGISTRY: list[type[Parser]] = []


def register(cls: type[Parser]) -> type[Parser]:
    _REGISTRY.append(cls)
    return cls


def all_parsers() -> list[type[Parser]]:
    return list(_REGISTRY)


def pick_parser(data: bytes, card: Optional[dict] = None) -> Optional[Parser]:
    """按匹配强度挑选解析器；强度相同则按 priority 降序。"""
    best_cls = None
    best_rank = 0
    for cls in _REGISTRY:
        p = cls()
        try:
            rank = p.match_rank(data, card)
        except Exception:
            rank = 0
        if rank > best_rank:
            best_rank = rank
            best_cls = cls
    return best_cls() if best_cls else None
