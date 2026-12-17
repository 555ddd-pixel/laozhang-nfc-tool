"""解析器包：导入即注册全部解析器。"""
from __future__ import annotations

from typing import Any, Optional

from .base import Parser, all_parsers, pick_parser, register

# 导入所有解析器模块以触发注册
from . import mifare_classic  # noqa: F401
from . import mifare_desfire  # noqa: F401
from . import mifare_ultralight  # noqa: F401
from . import ntag21x  # noqa: F401
from . import em4100  # noqa: F401
from . import iclass  # noqa: F401
from . import felica  # noqa: F401
from . import ndef  # noqa: F401


def auto_parse(data: bytes, card: Optional[dict] = None) -> dict[str, Any]:
    """自动挑选解析器解析数据。"""
    p = pick_parser(data, card)
    if p is None:
        return {"error": "没有匹配的解析器", "size": len(data),
                "hex_preview": data[:64].hex().upper()}
    result = p.parse(data, card)
    result.setdefault("parser", p.name)
    return result


def parse_file(path: str, card: Optional[dict] = None) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read()
    return auto_parse(data, card)


__all__ = ["Parser", "all_parsers", "pick_parser", "register",
           "auto_parse", "parse_file"]
