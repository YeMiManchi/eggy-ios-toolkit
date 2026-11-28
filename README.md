<div align="center">

<img src="assets/logo.svg" width="96" height="96" alt="Eggy iOS Toolkit Logo">

# Eggy iOS Toolkit

**把 iOS IPA 研究变成可复现、可审计、可验证的工程流程。**

Offline research · Strict verification · Reproducible by design

<br>

![Python](https://img.shields.io/badge/Python-3.10%2B-38bdf8?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-2dd4bf?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-7%20passing-22c55e?style=flat-square)
![Version](https://img.shields.io/badge/Version-0.1.0-38bdf8?style=flat-square)

</div>

<br>

<p align="center">
  <img src="assets/banner.svg" width="100%" alt="Eggy iOS Toolkit — Offline research, strict verification, reproducible by design">
</p>

---

## 项目边界

> **只发布工具，不发布游戏资产。**
>
> 本仓库包含原创 Python 工具、合成测试夹具和技术文档。**不包含**官方或修改后的 IPA、`client`、`script.npk`、Hyni 或其他 dylib、存档、设备日志、截图、账号数据或任何凭证。
>
> 所有输入文件必须由使用者合法自备。项目不提供绕过反作弊、付费、账号保护或检测机制的功能，也不与游戏厂商存在关联。

## 核心能力

| 模块 | 能力 | 关键保证 |
|---|---|---|
| `macho` | 解析 ARM64 Mach-O，向空填充区追加一条 `LC_LOAD_DYLIB` | 文件大小不变；命令流闭合；section 不重叠；重复依赖拒绝 |
| `packing` | 按 TrollStore 要求重打包 IPA，并执行全量校验 | `ZIP_STORED`；版本 20；无 data descriptor；无 extra；无 ZIP64 |
| `plist` | 对 plist 执行单键修改与语义差异验证 | 除目标键外，字典必须逐项相等 |
| `npk` | 解析 NXPK 头，验证 64KiB MD5 块哈希 | 明确版本边界；不反编译或重打包游戏脚本 |
| `cli` | 统一命令行与 `--json` 输出 | 脚本可集成；错误可解析；无需 GUI |

## 快速开始

### 环境要求

- Python 3.10+
- 无需 macOS、Xcode、越狱环境或设备连接
- 所有操作均在本地完成

### 安装

发布后可直接安装：

```bash
python -m pip install git+https://github.com/YeMiManchi/eggy-ios-toolkit.git
eggy-toolkit --help
```

本地开发：

```bash
git clone https://github.com/YeMiManchi/eggy-ios-toolkit.git
cd eggy-ios-toolkit
python -m pip install -e .
python -m unittest discover -s tests -v
```

## 使用示例

以下命令均以**使用者自备输入**为前提。仓库不附带任何示例游戏文件。

### 1. 检查 Mach-O

```bash
eggy-toolkit inspect-macho ./client --json
```

### 2. 追加一条 dylib 依赖

```bash
eggy-toolkit inject-dylib \
  ./client \
  ./client.patched \
  --dylib-name @executable_path/Frameworks/YourHook.dylib \
  --dylib-file ./YourHook.dylib \
  --expected-sha256 <SHA256> \
  --json
```

工具只修改 load command 头部和插入点空填充，不重排 section，也不改写代码签名。签名与设备运行验证仍由使用者自行负责。

### 3. 修改一个 plist 键

```bash
eggy-toolkit set-plist-key \
  ./Info.plist \
  ./Info.patched.plist \
  CADisableMinimumFrameDurationOnPhone \
  true \
  --type bool \
  --bundle com.example.app \
  --version 1.0.0 \
  --json

eggy-toolkit verify-plist-change \
  ./Info.plist \
  ./Info.patched.plist \
  CADisableMinimumFrameDurationOnPhone \
  true \
  --type bool \
  --json
```

### 4. 严格重打包 IPA

```bash
eggy-toolkit pack-ipa \
  ./source.ipa \
  ./output.ipa \
  --replace "Payload/client.app/client=./client.patched" \
  --replace "Payload/client.app/Info.plist=./Info.patched.plist" \
  --add "Payload/client.app/Frameworks/YourHook.dylib=./YourHook.dylib" \
  --json
```

### 5. 独立复核成品

```bash
eggy-toolkit verify-ipa \
  ./output.ipa \
  --source ./source.ipa \
  --replace "Payload/client.app/client=./client.patched" \
  --replace "Payload/client.app/Info.plist=./Info.patched.plist" \
  --add "Payload/client.app/Frameworks/YourHook.dylib=./YourHook.dylib" \
  --json
```

### 6. 检查 NXPK 容器

```bash
eggy-toolkit inspect-npk ./script.npk --expected-count 47060 --json
eggy-toolkit verify-npk-hashes ./script.npk ./script.npk_hash_list --json
```

> NXPK 条目数具有版本特异性。`47060` 只是 1.0.269 案例中的期望值，不应套用到其他版本。

## 工作流架构

```mermaid
flowchart LR
    A[User-provided inputs] --> B[Mach-O Inspector]
    A --> C[NXPK Inspector]
    A --> D[Plist Single-key Editor]
    B --> E[Patched client]
    D --> F[Patched plist]
    E --> G[Strict TrollStore Packer]
    F --> G
    C --> H[Block Hash Verification]
    G --> I[Full CRC + Byte Comparison]
    H --> I
    I --> J{All checks pass?}
    J -->|Yes| K[Local candidate artifact]
    J -->|No| L[Fail closed]
```

## 1.0.269 案例研究

本案例用于解释工具的设计背景。**完整构建依赖合法外部输入，仓库不提供游戏补丁载荷。**

| 版本 | 方案 | 真机结果 | 结论 |
|---|---|---|---|
| V1 | 脚本 HUD/设置 120 + Hyni 显示链 hook | 设置页 120，HUD 约 62 | hook 已生效，但系统层仍限制 |
| V2 | 修改 `IOSView -setFrameInterval:` | 仍约 60 | 类名归属错误，证伪 |
| V3 | 修改 `NXIOSView -setAnimationFrameInterval:` 共享间隔为 1 | 仍约 60 | 单独间隔补丁不足，证伪 |
| V4 | 回到 V1，仅增加 `CADisableMinimumFrameDurationOnPhone=true` | 用户确认设置、HUD、实际体验均为 120 | 单变量方案成立 |

关键经验：**显示链已经请求 120，不等于系统已经允许应用以 120 调度。** 当离线证据不足时，应使用单变量候选和真机反馈证伪，而不是继续叠加二进制补丁。

详细记录见 [案例研究](docs/case-study-269.md)。

## 验证证据

### 自动化测试

```text
Ran 7 tests
OK
```

覆盖：

- Mach-O 追加依赖、非零填充拒绝与重复依赖拒绝；
- 错误 SHA256 拒绝；
- 严格 IPA 往返与全量字节比较；
- 重复 ZIP 条目拒绝；
- plist 单键差异；
- NXPK 头与块哈希。

### 真实输入回归

在本次 1.0.269 官方输入上完成只读或临时文件回归：

```text
client header: 155 / 15816
first nonzero section: 0x8000
injected header: 156 / 15896
NPK entries: 47060
NPK hash blocks: 3333
plist single-key change: true
```

这些结果证明通用化工具与原流程兼容，**不等于对所有设备或所有版本的运行保证**。

更多细节见 [验证说明](docs/verification.md)。

## 目录结构

```text
eggy-ios-toolkit/
├── src/eggy_toolkit/
│   ├── cli.py
│   ├── macho.py
│   ├── npk.py
│   ├── packing.py
│   └── plist.py
├── tests/
│   └── test_toolkit.py
├── docs/
│   ├── architecture.md
│   ├── case-study-269.md
│   └── verification.md
├── assets/
│   ├── banner.svg
│   └── logo.svg
├── .github/
│   └── ISSUE_TEMPLATE/
├── CONTRIBUTING.md
├── LICENSE
├── NOTICE
├── SECURITY.md
└── pyproject.toml
```

## 已知限制

- 仅支持小端 ARM64 Mach-O。
- dylib 注入要求 load command 后、首个非零 section 前存在足够空填充。
- 不重签名、不部署、不连接设备，也不验证真实帧率。
- 不解析或修改 NeoX 字节码；NPK 模块只负责容器头和块哈希验证。
- 严格打包器面向经典 ZIP 4GiB 上限，不生成 ZIP64。
- 输出是否合法、稳定、符合目标平台要求，仍需使用者自行验证。

## 安全与法律

- 仅用于个人研究、互操作、备份与合法性审查。
- 遵守适用法律、平台规则和最终用户许可协议。
- 不提供隐藏、绕检、反作弊绕过、付费绕过或账号访问功能。
- 不对使用工具造成的数据丢失、封禁、设备损坏或法律风险作出保证。
- 产品名称和商标归各自权利人所有；本项目与网易无关联。

完整说明见 [NOTICE](NOTICE) 与 [SECURITY.md](SECURITY.md)。

## 贡献

欢迎提交合成测试、解析器改进、跨平台修复和文档完善。

- [贡献指南](CONTRIBUTING.md)
- [Bug 报告](https://github.com/YeMiManchi/eggy-ios-toolkit/issues/new/choose)
- [私密安全报告](https://github.com/YeMiManchi/eggy-ios-toolkit/security/advisories/new)

## 致谢

- 感谢 [CLI-Anything](https://github.com/HKUDS/CLI-Anything) 提供的 CLI/MCP 优先工作流启发。
- 感谢所有通过合成夹具和真实输入回归帮助改进工具的研究者。
- 本项目视觉素材为原创，不使用游戏美术、角色、标志或截图。

## 许可证

原创代码与文档采用 [MIT License](LICENSE)。第三方名称、商标与资产不属于本项目。
