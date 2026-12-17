"""nfc-universal 图形面板（tkinter）。

设计要点：
- 无读卡器时面板照常打开，所有控件可用，设备列表显示"未就绪"
- 设备探测在后台线程执行，带超时，不阻塞界面
- 自动探测 + 热插拔轮询（每 2 秒），插入即自动识别并选中
- 接上读卡器后点「解析」走完整链路：探测 → 读卡 → 读扇区 → 块级解析 → 显示
- 块级明细：每块 hex / ASCII / 金额（Value Block 或启发式）
- 支持复制到空卡、修改单个块
"""
from __future__ import annotations

import json
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any, Optional

from . import Card, KeyRecovery, MfDump, __version__
from . import registry
from .blocks import describe_block, describe_sector, encode_value_block
from .mifare import DEFAULT_KEYS, LAYOUTS, block_addr, probe_default_keys
from .parsers import auto_parse, parse_file
from .writer import CardWriter, split_dump

# 自动选中优先级：能力强的优先
_PRIORITY = ["Proxmark3", "PN532", "ACR122U", "PCSC", "AndroidNFC", "HIDReader"]
_POLL_MS = 2000


# ---------------------------------------------------------------- 工具

def _json_text(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False,
                      default=lambda b: b.hex().upper() if isinstance(b, (bytes, bytearray)) else str(b))


def _probe_one(cls) -> tuple[str, bool, str]:
    """探测单个驱动，返回 (设备名, 是否就绪, 说明)。全程吞异常。"""
    name = getattr(cls, "name", cls.__name__)
    try:
        dev = cls()
        ok = bool(dev.connect())
        try:
            dev.disconnect()
        except Exception:
            pass
        if ok:
            return name, True, "就绪"
        return name, False, "未检测到硬件"
    except Exception as e:
        return name, False, f"{type(e).__name__}: {e}"


def _pick_best(ready: list[str]) -> Optional[str]:
    for p in _PRIORITY:
        if p in ready:
            return p
    return ready[0] if ready else None


# ---------------------------------------------------------------- 主面板

class NfcPanel(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"NFC 通用工具 v{__version__}")
        self.geometry("1320x820")
        self.minsize(1080, 680)

        self._devices: dict[str, type] = {}
        self._ready: dict[str, bool] = {}
        self._selected: Optional[str] = None
        self._card: Optional[Card] = None
        self._dump_blob: Optional[bytes] = None
        self._sector_blocks: dict[int, list[bytes]] = {}
        self._keys: dict[int, str] = {}
        self._q: "queue.Queue[tuple]" = queue.Queue()
        self._probing = False
        self._last_ready: set[str] = set()

        self._build()
        self.after(100, self._drain_queue)
        self.after(200, self.refresh_devices)
        self.after(_POLL_MS, self._poll_hotplug)

    # ------------------------------------------------------------ 布局

    def _build(self) -> None:
        top = ttk.Frame(self, padding=(10, 8))
        top.pack(fill="x")
        ttk.Label(top, text="NFC 通用工具", font=("", 13, "bold")).pack(side="left")
        ttk.Label(top, text=f"  v{__version__}", foreground="#666").pack(side="left")
        self.btn_refresh = ttk.Button(top, text="刷新设备", command=self.refresh_devices)
        self.btn_refresh.pack(side="right")

        body = ttk.Frame(self, padding=(10, 0, 10, 10))
        body.pack(fill="both", expand=True)

        # ---- 左栏
        left = ttk.Frame(body, width=260)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)

        ttk.Label(left, text="读卡器", font=("", 10, "bold")).pack(anchor="w", pady=(0, 4))
        self.lst_dev = tk.Listbox(left, height=8, exportselection=False, activestyle="none")
        self.lst_dev.pack(fill="x")
        self.lst_dev.bind("<<ListboxSelect>>", self._on_pick_device)

        self.lbl_dev_state = ttk.Label(left, text="探测中…", foreground="#666",
                                       wraplength=250, justify="left")
        self.lbl_dev_state.pack(anchor="w", pady=(4, 10))

        ttk.Label(left, text="密钥 Key A（留空=自动试默认表）",
                  font=("", 10, "bold")).pack(anchor="w", pady=(0, 4))
        self.ent_key = ttk.Entry(left)
        self.ent_key.pack(fill="x")

        ttk.Label(left, text="卡布局", font=("", 10, "bold")).pack(anchor="w", pady=(10, 4))
        self.var_layout = tk.StringVar(value="MIFARE_1K")
        ttk.Combobox(left, textvariable=self.var_layout, state="readonly",
                     values=list(LAYOUTS)).pack(fill="x")

        ttk.Separator(left).pack(fill="x", pady=10)

        for text, cmd in [
            ("扫描卡片", self.do_scan),
            ("解析（读卡→出内容）", self.do_parse),
            ("破解密钥", self.do_crack),
            ("导出 dump", self.do_export),
            ("解析 dump 文件", self.do_parse_file),
        ]:
            ttk.Button(left, text=text, command=cmd).pack(fill="x", pady=3)

        ttk.Separator(left).pack(fill="x", pady=10)
        ttk.Label(left, text="写卡操作", font=("", 10, "bold")).pack(anchor="w", pady=(0, 4))
        ttk.Button(left, text="复制到空卡", command=self.do_clone).pack(fill="x", pady=3)
        ttk.Button(left, text="修改选中块", command=self.do_edit_block).pack(fill="x", pady=3)
        ttk.Button(left, text="修改金额", command=self.do_edit_amount).pack(fill="x", pady=3)

        # ---- 右栏
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))

        info = ttk.LabelFrame(right, text="卡片信息", padding=8)
        info.pack(fill="x")
        self.var_uid = tk.StringVar(value="—")
        self.var_atqa = tk.StringVar(value="—")
        self.var_sak = tk.StringVar(value="—")
        self.var_type = tk.StringVar(value="—")
        self.var_proto = tk.StringVar(value="—")
        for i, (label, var) in enumerate([
            ("UID", self.var_uid), ("ATQA", self.var_atqa), ("SAK", self.var_sak),
            ("类型", self.var_type), ("协议", self.var_proto),
        ]):
            r, c = divmod(i, 3)
            ttk.Label(info, text=f"{label}:").grid(row=r, column=c * 2, sticky="e",
                                                   padx=(0, 4), pady=2)
            ttk.Label(info, textvariable=var, foreground="#0a5").grid(
                row=r, column=c * 2 + 1, sticky="w", padx=(0, 16), pady=2)

        # 扇区表
        mid = ttk.LabelFrame(right, text="扇区数据", padding=6)
        mid.pack(fill="both", expand=True, pady=(10, 0))
        cols = ("sector", "blocks", "keyA", "access")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=7)
        for cid, text, w in [
            ("sector", "扇区", 60), ("blocks", "块数据", 560),
            ("keyA", "Key A", 110), ("access", "访问位", 100),
        ]:
            self.tree.heading(cid, text=text)
            self.tree.column(cid, width=w, anchor="w")
        vsb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_pick_sector)

        # 块级明细
        blk = ttk.LabelFrame(right, text="块级明细（含金额识别）", padding=6)
        blk.pack(fill="both", expand=True, pady=(10, 0))
        bcols = ("addr", "hex", "ascii", "kind", "amount")
        self.tree_blk = ttk.Treeview(blk, columns=bcols, show="headings", height=8)
        for cid, text, w in [
            ("addr", "块", 50), ("hex", "Hex", 340), ("ascii", "ASCII", 150),
            ("kind", "类型", 110), ("amount", "金额", 110),
        ]:
            self.tree_blk.heading(cid, text=text)
            self.tree_blk.column(cid, width=w, anchor="w")
        bvsb = ttk.Scrollbar(blk, orient="vertical", command=self.tree_blk.yview)
        self.tree_blk.configure(yscrollcommand=bvsb.set)
        self.tree_blk.pack(side="left", fill="both", expand=True)
        bvsb.pack(side="right", fill="y")

        # 解析结果
        res = ttk.LabelFrame(right, text="解析结果", padding=6)
        res.pack(fill="both", expand=True, pady=(10, 0))
        self.txt = tk.Text(res, height=10, wrap="none", font=("Consolas", 9))
        ysb = ttk.Scrollbar(res, orient="vertical", command=self.txt.yview)
        xsb = ttk.Scrollbar(res, orient="horizontal", command=self.txt.xview)
        self.txt.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.txt.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        res.rowconfigure(0, weight=1)
        res.columnconfigure(0, weight=1)

        self.status = ttk.Label(self, text="就绪", relief="sunken", anchor="w",
                                padding=(8, 4))
        self.status.pack(fill="x", side="bottom")

    # ------------------------------------------------------------ 队列

    def _drain_queue(self) -> None:
        try:
            while True:
                fn, args = self._q.get_nowait()
                try:
                    fn(*args)
                except Exception as e:
                    self.set_status(f"回调异常: {e}")
        except queue.Empty:
            pass
        self.after(100, self._drain_queue)

    def post(self, fn, *args) -> None:
        self._q.put((fn, args))

    def set_status(self, text: str) -> None:
        self.status.configure(text=text)

    # ------------------------------------------------------------ 设备

    def refresh_devices(self) -> None:
        if self._probing:
            return
        self._probing = True
        self.set_status("正在探测读卡器…")
        self.btn_refresh.configure(state="disabled")
        threading.Thread(target=self._probe_worker, daemon=True).start()

    def _probe_worker(self) -> None:
        try:
            reg = registry.available()
        except Exception as e:
            self.post(self._probe_done, {}, f"注册表加载失败: {e}", False)
            return
        results: dict[str, tuple[bool, str]] = {}
        for name, cls in reg.items():
            _, ok, msg = _probe_one(cls)
            results[name] = (ok, msg)
        self.post(self._probe_done, results, None, False)

    def _probe_done(self, results: dict, err: Optional[str], silent: bool) -> None:
        self._probing = False
        self.btn_refresh.configure(state="normal")
        self._devices = registry.available()
        self.lst_dev.delete(0, "end")
        self._ready = {}
        for name in self._devices:
            ok, msg = results.get(name, (False, "未探测"))
            self._ready[name] = ok
            mark = "●" if ok else "○"
            self.lst_dev.insert("end", f"{mark} {name}  —  {msg}")

        ready = [n for n, ok in self._ready.items() if ok]
        ready_set = set(ready)

        if err:
            self.lbl_dev_state.configure(text=err, foreground="#c00")
            self.set_status("设备探测失败")
            return

        if ready:
            self.lbl_dev_state.configure(text=f"已就绪: {', '.join(ready)}",
                                         foreground="#0a5")
            # 当前选中仍就绪则保持，否则自动切到最优
            if self._selected not in ready_set:
                best = _pick_best(ready)
                self._selected = best
                idx = list(self._devices).index(best)
                self.lst_dev.selection_clear(0, "end")
                self.lst_dev.selection_set(idx)
                if not silent:
                    self.set_status(f"探测完成，已自动选中 {best}")
                else:
                    self.set_status(f"检测到新设备：{best}，已自动选中")
            else:
                idx = list(self._devices).index(self._selected)
                self.lst_dev.selection_clear(0, "end")
                self.lst_dev.selection_set(idx)
                if not silent:
                    self.set_status(f"探测完成，{len(ready)} 个读卡器就绪")
        else:
            self.lbl_dev_state.configure(
                text="未检测到读卡器。面板可正常使用；接入后会自动识别。",
                foreground="#c60")
            if not silent:
                self.set_status("未检测到读卡器（面板仍可用）")

        self._last_ready = ready_set

    def _poll_hotplug(self) -> None:
        """每 2 秒后台探测一次，检测热插拔。"""
        if not self._probing:
            self._probing = True
            threading.Thread(target=self._hotplug_worker, daemon=True).start()
        self.after(_POLL_MS, self._poll_hotplug)

    def _hotplug_worker(self) -> None:
        try:
            reg = registry.available()
        except Exception:
            self.post(self._probe_done, {}, None, True)
            return
        results: dict[str, tuple[bool, str]] = {}
        for name, cls in reg.items():
            _, ok, msg = _probe_one(cls)
            results[name] = (ok, msg)
        self.post(self._probe_done, results, None, True)

    def _on_pick_device(self, _evt=None) -> None:
        sel = self.lst_dev.curselection()
        if not sel:
            return
        name = list(self._devices)[sel[0]]
        self._selected = name
        ok = self._ready.get(name, False)
        self.set_status(f"已选 {name}（{'就绪' if ok else '未就绪'}）")

    def _get_device(self):
        name = self._selected
        if not name:
            ready = [n for n, ok in self._ready.items() if ok]
            name = _pick_best(ready)
        if not name:
            return None, "未检测到读卡器，请接入后重试"
        if not self._ready.get(name, False):
            return None, f"{name} 未就绪"
        try:
            return self._devices[name](), None
        except Exception as e:
            return None, f"{name} 初始化失败: {e}"

    # ------------------------------------------------------------ 扫描

    def do_scan(self) -> None:
        dev, err = self._get_device()
        if err:
            messagebox.showinfo("扫描卡片", err)
            self.set_status(err)
            return
        self.set_status("正在扫描卡片…")
        threading.Thread(target=self._scan_worker, args=(dev,), daemon=True).start()

    def _scan_worker(self, dev) -> None:
        try:
            dev.connect()
            info = dev.poll()
        except Exception as e:
            self.post(self.set_status, f"扫描失败: {e}")
            return
        finally:
            try:
                dev.disconnect()
            except Exception:
                pass
        if not info:
            self.post(self.set_status, "未检测到卡片，请把卡放到读卡器上")
            self.post(messagebox.showinfo, "扫描卡片", "未检测到卡片")
            return
        card = Card.from_poll(info)
        self.post(self._show_card, card)
        self.post(self.set_status, f"扫描完成: {card.uid} / {card.card_type}")

    def _show_card(self, card: Card) -> None:
        self._card = card
        self.var_uid.set(card.uid or "—")
        self.var_atqa.set(card.atqa or "—")
        self.var_sak.set(card.sak or "—")
        self.var_type.set(card.card_type or "—")
        self.var_proto.set(card.protocol or "—")

    # ------------------------------------------------------------ 解析

    def do_parse(self) -> None:
        dev, err = self._get_device()
        if err:
            messagebox.showinfo("解析", err)
            self.set_status(err)
            return
        key = self.ent_key.get().strip().upper() or None
        layout = self.var_layout.get()
        self.set_status("正在读卡并解析…")
        threading.Thread(target=self._parse_worker,
                         args=(dev, key, layout), daemon=True).start()

    def _parse_worker(self, dev, key: Optional[str], layout: str) -> None:
        try:
            dev.connect()
        except Exception as e:
            self.post(self.set_status, f"连接失败: {e}")
            self.post(messagebox.showinfo, "解析", f"连接失败: {e}")
            return
        try:
            info = dev.poll()
            if not info:
                self.post(self.set_status, "未检测到卡片")
                self.post(messagebox.showinfo, "解析", "未检测到卡片，请把卡放到读卡器上")
                return
            card = Card.from_poll(info)
            self.post(self._show_card, card)

            n_sectors = LAYOUTS[layout]["sectors"]
            keys: dict[int, tuple] = {}
            for s in range(n_sectors):
                k = key or probe_default_keys(dev, s * 4)
                if k:
                    keys[s] = (k, None)

            d = MfDump(dev)
            d.full_dump(keys, layout)
            blob = d.to_bin(layout)
            self._dump_blob = blob
            self._keys = {s: k[0] for s, k in keys.items() if k[0]}
            self._sector_blocks = split_dump(blob, layout)

            parsed = auto_parse(blob)
            self.post(self._fill_sectors, parsed)
            self.post(self._fill_result, parsed)
            self.post(self.set_status,
                      f"解析完成: {card.card_type}，{len(keys)}/{n_sectors} 扇区可读")
        except Exception as e:
            self.post(self.set_status, f"解析失败: {e}")
            self.post(messagebox.showinfo, "解析", f"解析失败: {e}")
        finally:
            try:
                dev.disconnect()
            except Exception:
                pass

    def _fill_sectors(self, parsed: dict) -> None:
        self.tree.delete(*self.tree.get_children())
        sectors = parsed.get("sectors") or []
        if isinstance(sectors, dict):
            sectors = list(sectors.values())
        for s in sectors:
            if not isinstance(s, dict):
                continue
            blocks = s.get("blocks") or []
            if isinstance(blocks, list):
                blocks_txt = " ".join(
                    b.hex().upper() if isinstance(b, (bytes, bytearray)) else str(b)
                    for b in blocks)
            else:
                blocks_txt = str(blocks)
            self.tree.insert("", "end", values=(
                s.get("sector", ""), blocks_txt,
                s.get("keyA", ""), s.get("access_bits", ""),
            ))

    def _on_pick_sector(self, _evt=None) -> None:
        """选中扇区 → 填充块级明细。"""
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        try:
            sector = int(vals[0])
        except Exception:
            return
        layout = self.var_layout.get()
        blocks = self._sector_blocks.get(sector)
        if not blocks:
            return
        self._fill_blocks(sector, blocks, layout)

    def _fill_blocks(self, sector: int, blocks: list[bytes], layout: str) -> None:
        self.tree_blk.delete(*self.tree_blk.get_children())
        descs = describe_sector(blocks, sector, layout)
        for d in descs:
            kind = d.get("kind", "")
            if kind == "value_block":
                kind_txt = "Value Block"
            elif kind == "amount_guess":
                kind_txt = f"金额候选@{d.get('offset')}"
            elif kind == "trailer":
                kind_txt = "尾块"
            elif d.get("is_blank"):
                kind_txt = "空白"
            else:
                kind_txt = "数据"
            amt = d.get("amount")
            amt_txt = f"{amt:.2f}" if isinstance(amt, (int, float)) else ""
            self.tree_blk.insert("", "end", values=(
                d.get("addr", ""), d.get("hex", ""), d.get("ascii", ""),
                kind_txt, amt_txt,
            ))

    def _fill_result(self, parsed: dict) -> None:
        self.txt.delete("1.0", "end")
        self.txt.insert("1.0", _json_text(parsed))

    # ------------------------------------------------------------ 破解

    def do_crack(self) -> None:
        dev, err = self._get_device()
        if err:
            messagebox.showinfo("破解密钥", err)
            self.set_status(err)
            return
        self.set_status("正在恢复密钥…")
        threading.Thread(target=self._crack_worker, args=(dev,), daemon=True).start()

    def _crack_worker(self, dev) -> None:
        try:
            dev.connect()
            kr = KeyRecovery(dev)
            key = kr.recover(block=0)
        except Exception as e:
            self.post(self.set_status, f"破解失败: {e}")
            self.post(messagebox.showinfo, "破解密钥", f"破解失败: {e}")
            return
        finally:
            try:
                dev.disconnect()
            except Exception:
                pass
        if key:
            self.post(self.ent_key.delete, 0, "end")
            self.post(self.ent_key.insert, 0, key)
            self.post(self.set_status, f"已恢复密钥: {key}")
        else:
            self.post(self.set_status, "未恢复出密钥")
            self.post(messagebox.showinfo, "破解密钥", "未恢复出密钥")

    # ------------------------------------------------------------ 导出/导入

    def do_export(self) -> None:
        if not self._dump_blob:
            messagebox.showinfo("导出 dump", "还没有 dump 数据，请先点「解析」")
            return
        path = filedialog.asksaveasfilename(
            title="保存 dump", defaultextension=".bin",
            filetypes=[("二进制 dump", "*.bin"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self._dump_blob)
            self.set_status(f"已写入 {path} ({len(self._dump_blob)} 字节)")
        except Exception as e:
            messagebox.showinfo("导出 dump", f"写入失败: {e}")

    def do_parse_file(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 dump 文件",
            filetypes=[("二进制 dump", "*.bin"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            with open(path, "rb") as f:
                blob = f.read()
            parsed = parse_file(path)
        except Exception as e:
            messagebox.showinfo("解析文件", f"解析失败: {e}")
            return
        self._dump_blob = blob
        layout = "MIFARE_4K" if len(blob) == 4096 else "MIFARE_1K"
        self.var_layout.set(layout)
        self._sector_blocks = split_dump(blob, layout)
        self._fill_sectors(parsed)
        self._fill_result(parsed)
        self.set_status(f"已解析 {path}")

    # ------------------------------------------------------------ 写卡

    def do_clone(self) -> None:
        """把当前 dump 复制到另一张空卡。"""
        if not self._dump_blob:
            messagebox.showinfo("复制到空卡", "还没有源卡数据，请先点「解析」读一张卡")
            return
        dev, err = self._get_device()
        if err:
            messagebox.showinfo("复制到空卡", err)
            return
        if not getattr(dev.capability, "write", False):
            messagebox.showinfo("复制到空卡", f"{dev.name} 不支持写入")
            return
        if not messagebox.askyesno(
                "复制到空卡",
                "请把目标空卡放到读卡器上，然后点「是」开始写入。\n\n"
                "注意：扇区 0 块 0（厂商块）和尾块默认不写。"):
            return
        layout = self.var_layout.get()
        keys = dict(self._keys)
        if not keys:
            key = self.ent_key.get().strip().upper()
            if key:
                keys = {s: key for s in range(LAYOUTS[layout]["sectors"])}
        if not keys:
            messagebox.showinfo("复制到空卡", "没有可用密钥，请先解析源卡或填写 Key A")
            return
        self.set_status("正在写入目标卡…")
        threading.Thread(target=self._clone_worker,
                         args=(dev, self._dump_blob, keys, layout), daemon=True).start()

    def _clone_worker(self, dev, blob: bytes, keys: dict, layout: str) -> None:
        try:
            dev.connect()
            info = dev.poll()
            if not info:
                self.post(self.set_status, "未检测到目标卡")
                self.post(messagebox.showinfo, "复制到空卡", "未检测到目标卡，请放卡后重试")
                return
            w = CardWriter(dev)
            summary = w.clone(blob, keys, layout)
            self.post(self.set_status,
                      f"写入完成: {summary['blocks_written']} 块成功，"
                      f"{summary['blocks_failed']} 块失败")
            self.post(messagebox.showinfo, "复制到空卡",
                      f"扇区写入 {summary['sectors_written']}/{summary['sectors_total']}\n"
                      f"块写入 {summary['blocks_written']}\n"
                      f"块失败 {summary['blocks_failed']}")
        except Exception as e:
            self.post(self.set_status, f"写入失败: {e}")
            self.post(messagebox.showinfo, "复制到空卡", f"写入失败: {e}")
        finally:
            try:
                dev.disconnect()
            except Exception:
                pass

    def do_edit_block(self) -> None:
        """修改选中的块（hex 输入）。"""
        sel = self.tree_blk.selection()
        if not sel:
            messagebox.showinfo("修改块", "请先在「块级明细」里选中一个块")
            return
        vals = self.tree_blk.item(sel[0], "values")
        addr = int(vals[0])
        cur = vals[1]
        new_hex = simpledialog.askstring(
            "修改块", f"块 {addr} 当前值：\n{cur}\n\n输入新的 32 位 hex：",
            initialvalue=cur, parent=self)
        if not new_hex:
            return
        new_hex = new_hex.replace(" ", "").upper()
        if len(new_hex) != 32:
            messagebox.showinfo("修改块", "必须是 32 位 hex（16 字节）")
            return
        try:
            data = bytes.fromhex(new_hex)
        except Exception as e:
            messagebox.showinfo("修改块", f"hex 格式错误: {e}")
            return
        self._write_block(addr, data)

    def do_edit_amount(self) -> None:
        """修改选中块的金额（按 Value Block 编码）。"""
        sel = self.tree_blk.selection()
        if not sel:
            messagebox.showinfo("修改金额", "请先在「块级明细」里选中一个块")
            return
        vals = self.tree_blk.item(sel[0], "values")
        addr = int(vals[0])
        cur = vals[4] or "0"
        new_amt = simpledialog.askstring(
            "修改金额", f"块 {addr} 当前金额：{cur}\n\n输入新金额（元）：",
            initialvalue=cur, parent=self)
        if not new_amt:
            return
        try:
            cents = int(round(float(new_amt) * 100))
        except Exception:
            messagebox.showinfo("修改金额", "金额格式错误")
            return
        data = encode_value_block(cents, addr=addr & 0xFF)
        self._write_block(addr, data)

    def _write_block(self, addr: int, data: bytes) -> None:
        dev, err = self._get_device()
        if err:
            messagebox.showinfo("写卡", err)
            return
        if not getattr(dev.capability, "write", False):
            messagebox.showinfo("写卡", f"{dev.name} 不支持写入")
            return
        key = self.ent_key.get().strip().upper()
        if not key:
            sector = addr // 4
            key = self._keys.get(sector, "")
        if not key:
            messagebox.showinfo("写卡", "需要 Key A，请先解析或手动填写")
            return
        self.set_status(f"正在写块 {addr}…")
        threading.Thread(target=self._write_worker,
                         args=(dev, addr, data, key), daemon=True).start()

    def _write_worker(self, dev, addr: int, data: bytes, key: str) -> None:
        try:
            dev.connect()
            w = CardWriter(dev)
            ok = w.write_block(addr, data, key, "A")
            if ok:
                self.post(self.set_status, f"块 {addr} 写入成功并已回读校验")
                self.post(messagebox.showinfo, "写卡", f"块 {addr} 写入成功")
            else:
                self.post(self.set_status, f"块 {addr} 写入失败")
                self.post(messagebox.showinfo, "写卡", f"块 {addr} 写入失败")
        except Exception as e:
            self.post(self.set_status, f"写入失败: {e}")
            self.post(messagebox.showinfo, "写卡", f"写入失败: {e}")
        finally:
            try:
                dev.disconnect()
            except Exception:
                pass


def run() -> int:
    app = NfcPanel()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
