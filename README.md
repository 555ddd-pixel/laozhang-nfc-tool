# 老张的自用NFC读卡软件

统一 NFC 读卡 / 分区解析 / 数据写入工具。设备层与卡类型层双插件化，支持多种读卡器与多种卡片类型。

## 安装

```bash
pip install -r requirements.txt
```

## 结构

```
nfc-universal/
├── nfc/
│   ├── device.py        设备抽象基类 + Capability 能力位图
│   ├── registry.py      设备注册表（自动发现 / probe / pick）
│   ├── card.py          统一卡片对象（ATQA/SAK → 卡类型）
│   ├── mifare.py        MIFARE Classic 指令层 + 访问位解码
│   ├── blocks.py        块级明细解析（Value Block / 金额识别）
│   ├── writer.py        写卡（复制到空卡 / 修改块数据）
│   ├── attacks.py       密钥调度
│   ├── drivers/         6 个驱动
│   │   ├── pn532.py         PN532 (UART)
│   │   ├── acr122u.py       ACR122U (PC/SC)
│   │   ├── proxmark3.py     Proxmark3 (CLI)
│   │   ├── pcsc.py          通用 PC/SC
│   │   ├── android_nfc.py   手机 NFC (ADB)
│   │   └── hid_reader.py    HID 键盘读卡器 (UID only)
│   └── parsers/         8 个卡类型解析器
│       ├── mifare_classic.py
│       ├── mifare_desfire.py
│       ├── mifare_ultralight.py
│       ├── ntag21x.py
│       ├── em4100.py
│       ├── iclass.py
│       ├── felica.py
│       └── ndef.py
├── cli.py
└── tests/test_offline.py
```

## 设备能力矩阵

| 设备 | 读UID | 读明文 | 读加密 | 写 | 模拟 | 嗅探 |
|---|---|---|---|---|---|---|
| PN532 | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| ACR122U | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Proxmark3 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PCSC | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| AndroidNFC | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| HIDReader | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |

上层按 `capability` 调度，不按设备名分支。

## 图形面板

双击 `nfc-tool.exe` 打开面板，无需读卡器也能正常打开。

- 自动探测读卡器，热插拔 2 秒内自动识别并选中
- 扫描卡片：UID / ATQA / SAK，自动判定卡类型
- 扇区表 + 块级明细表（Hex / ASCII / 类型 / 金额）
- 金额识别：MIFARE Value Block 标准格式 + 启发式识别
- 复制到空卡：逐扇区写入并回读校验
- 修改选中块 / 修改金额
- 导出 dump / 解析已有 dump 文件

## CLI

```bash
python cli.py devices              # 探测可用读卡器
python cli.py scan                 # 扫描卡片
python cli.py dump --key FFFFFFFFFFFF --out card.bin
python cli.py parse --file card.bin
python cli.py parse-hex --hex 030FD1010A550470686F6E652E636F6D
```

## 解析器匹配规则

`pick_parser` 按匹配强度排序，强度 = 基础分 + priority：

| 匹配方式 | 基础分 |
|---|---|
| card_type 关键词命中 | 3000 |
| 内容嗅探 `sniff()` 命中 | 2000 |
| 数据长度命中 | 1000 |

同一强度按 `priority` 降序。NDEF priority=100，Classic priority=10，
所以 1024 字节数据里若存在合法 NDEF TLV，NDEF 优先；否则走 Classic。

## 扩展

**加一个读卡器**：继承 `Device`，声明 `Capability`，实现 `connect/poll/read_block`，
在 `registry.py` 的 `_DRIVER_MODULES` 里加一行。

**加一个卡类型**：继承 `Parser`，实现 `parse()`，可选实现 `sniff()`，
在 `parsers/__init__.py` 里 import 一行即自动注册。

## 离线自测

```bash
python tests/test_offline.py
```

覆盖：块地址布局（1K/4K）、尾块解析、访问位解码、Classic 解析、
NDEF 解析、卡类型分类、EM4100。
