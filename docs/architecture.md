# 架构说明

## 设计目标

Eggy iOS Toolkit 把一次性的 IPA 研究动作拆成可独立验证的步骤。每个模块只做一件事，并且默认拒绝不确定状态。

## 模块边界

### `macho.py`

- 解析小端 64 位 Mach-O。
- 遍历 load command，检查 `cmdsize`、命令流闭合和 section 文件边界。
- 构造标准 `LC_LOAD_DYLIB`。
- 仅把新命令写入首个非零 section 前的空填充。
- 不重排 section，不修改代码段，不重签名。

### `packing.py`

- 保留源 ZIP 条目顺序，新增条目追加在末尾。
- 所有条目使用 `ZIP_STORED`。
- create/extract version 固定为 20。
- 不使用 data descriptor、extra 字段或 ZIP64。
- 打包后立即执行全量 CRC 和参考字节比较。
- 文件超过 2GiB 但低于经典 ZIP 4GiB 上限时仍可处理。

### `plist.py`

- 读取和写入 XML plist。
- 支持 bundle/version 前置校验。
- 验证时删除目标键，再与原始字典整体比较。
- 任何额外键值变化都会导致失败。

### `npk.py`

- 只解析 NXPK 24 字节头。
- 校验 mode、条目数和索引边界。
- 验证每 64KiB 块的 MD5 hex 拼接值。
- 不实现 NeoX 字节码反编译、解包或重打包。

### `cli.py`

- 提供统一入口 `eggy-toolkit`。
- 每个命令支持 `--json`。
- 错误以非零退出码返回，JSON 模式输出可解析错误对象。

## 数据流

```text
合法自备输入
  ├─ Mach-O ── parse ── inject ── verify
  ├─ plist ─── read ─── set key ─ verify single-key diff
  ├─ NXPK ─── inspect header ─ verify block hashes
  └─ IPA ──── pack ───── full CRC + byte comparison
```

## 失败关闭原则

- 输出已存在且未指定 `--force`：拒绝覆盖。
- 依赖已存在：拒绝重复注入。
- 插入空间不足或空填充不是全零：拒绝注入。
- ZIP 结构不符合 TrollStore 要求：拒绝验证。
- 未改动条目与源文件不一致：拒绝验证。
- plist 存在额外变化：拒绝验证。
