#!/usr/bin/env python3
"""nfc-universal 命令行入口。"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from nfc import Card, KeyRecovery, MfDump, __version__
from nfc import registry
from nfc.mifare import DEFAULT_KEYS, LAYOUTS, probe_default_keys
from nfc.parsers import auto_parse, parse_file


def _dump_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False,
                      default=lambda b: b.hex().upper() if isinstance(b, bytes) else str(b))


def _emit(text: str) -> None:
    """安全输出：控制台编码不支持时降级为转义，避免 UnicodeEncodeError。"""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        sys.stdout.write(text + "\n")
    except UnicodeEncodeError:
        safe = text.encode(enc, errors="backslashreplace").decode(enc, errors="replace")
        sys.stdout.write(safe + "\n")
    sys.stdout.flush()


def _err(text: str) -> None:
    """安全错误输出。"""
    enc = getattr(sys.stderr, "encoding", None) or "utf-8"
    try:
        sys.stderr.write(text + "\n")
    except UnicodeEncodeError:
        safe = text.encode(enc, errors="backslashreplace").decode(enc, errors="replace")
        sys.stderr.write(safe + "\n")
    sys.stderr.flush()


def cmd_devices(args) -> int:
    found = registry.probe()
    _emit(_dump_json(found))
    return 0


def cmd_scan(args) -> int:
    if args.device:
        cls = registry.get(args.device)
        dev = cls()
    else:
        dev = registry.pick("read_uid")
        if dev is None:
            _err("未找到可用读卡器")
            return 1
    try:
        dev.connect()
        info = dev.poll()
    finally:
        dev.disconnect()
    if not info:
        _err("未检测到卡片")
        return 1
    card = Card.from_poll(info)
    _emit(_dump_json(card.to_dict()))
    return 0


def cmd_crack(args) -> int:
    cls = registry.get(args.device) if args.device else None
    dev = cls() if cls else registry.pick("read_encrypted")
    if dev is None:
        _err("未找到支持密钥恢复的读卡器")
        return 1
    dev.connect()
    try:
        kr = KeyRecovery(dev)
        key = kr.recover(
            block=args.block,
            known_block=args.known_block,
            known_key=args.known_key,
            target_block=args.target_block,
        )
    finally:
        dev.disconnect()
    if key:
        _emit(f"KEY={key}")
        return 0
    _err("未恢复出密钥")
    return 1


def cmd_dump(args) -> int:
    cls = registry.get(args.device) if args.device else None
    dev = cls() if cls else registry.pick("read_encrypted")
    if dev is None:
        _err("未找到读卡器")
        return 1
    dev.connect()
    try:
        layout = args.layout
        n_sectors = LAYOUTS[layout]["sectors"]
        keys = {}
        for s in range(n_sectors):
            k = args.key or probe_default_keys(dev, s * 4)
            if k:
                keys[s] = (k, None)
        d = MfDump(dev)
        d.full_dump(keys, layout)
        blob = d.to_bin(layout)
    finally:
        dev.disconnect()
    if args.out:
        with open(args.out, "wb") as f:
            f.write(blob)
        _emit(f"已写入 {args.out} ({len(blob)} 字节)")
    else:
        _emit(blob.hex().upper())
    return 0


def cmd_parse(args) -> int:
    result = parse_file(args.file)
    _emit(_dump_json(result))
    return 0


def cmd_parse_hex(args) -> int:
    data = bytes.fromhex(args.hex)
    _emit(_dump_json(auto_parse(data)))
    return 0


def cmd_gui(args) -> int:
    from nfc.gui import run
    return run()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="nfc-universal",
                                 description="统一 NFC 读卡器工具")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=False)

    p = sub.add_parser("gui", help="启动图形面板")
    p.set_defaults(func=cmd_gui)

    p = sub.add_parser("devices", help="探测可用读卡器")
    p.set_defaults(func=cmd_devices)

    p = sub.add_parser("scan", help="扫描卡片")
    p.add_argument("--device", help="指定设备名")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("crack", help="恢复密钥")
    p.add_argument("--device")
    p.add_argument("--block", type=int, default=0)
    p.add_argument("--known-block", type=int)
    p.add_argument("--known-key")
    p.add_argument("--target-block", type=int)
    p.set_defaults(func=cmd_crack)

    p = sub.add_parser("dump", help="全卡 dump")
    p.add_argument("--device")
    p.add_argument("--key")
    p.add_argument("--layout", default="MIFARE_1K",
                   choices=list(LAYOUTS))
    p.add_argument("--out")
    p.set_defaults(func=cmd_dump)

    p = sub.add_parser("parse", help="解析 dump 文件")
    p.add_argument("--file", required=True)
    p.set_defaults(func=cmd_parse)

    p = sub.add_parser("parse-hex", help="解析十六进制数据")
    p.add_argument("--hex", required=True)
    p.set_defaults(func=cmd_parse_hex)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        # 无参数运行 → 默认启动图形面板
        return cmd_gui(args)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
