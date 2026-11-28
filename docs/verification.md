# 验证说明

## 自动化测试

运行：

```bash
python -m unittest discover -s tests -v
```

测试只使用临时目录和合成数据，不需要游戏文件、设备或网络。

| 测试 | 验证点 |
|---|---|
| `test_macho_injection_is_append_only` | 文件大小不变、命令数增加、尾部字节不变、重复依赖拒绝 |
| `test_macho_rejects_nonzero_padding` | 插入区不是全零空填充时失败 |
| `test_macho_rejects_wrong_hash` | dylib SHA256 不匹配时失败 |
| `test_strict_ipa_round_trip` | 存储模式、ZIP 版本、CRC、替换/新增/未改动条目逐字节一致 |
| `test_packing_rejects_duplicate_entries` | 重复条目失败 |
| `test_plist_single_key_change` | 单键修改成立，额外键变化失败 |
| `test_npk_header_and_hash_list` | NXPK 头、期望条目数、块哈希和 CLI JSON 输出 |

## 真实输入回归

本次开发过程中对合法自备的 1.0.269 官方输入执行了只读或临时文件回归：

```text
client header before: ncmds=155 sizeofcmds=15816
first nonzero section: 0x8000
client header after:  ncmds=156 sizeofcmds=15896
NPK entries: 47060
NPK hash blocks: 3333
plist single-key change: true
```

临时输出在验证后自动删除，没有写入发布仓库。

## 发布前检查

```bash
python -m pip install -e .
python -m compileall -q src tests
python -m unittest discover -s tests -v
eggy-toolkit --help
git status --short
git diff --cached --stat
```

发布仓库还必须确认：

- 不存在 `*.ipa`、`*.dylib`、`*.npk`、`*.log`、截图或存档；
- 不存在硬编码个人路径；
- 不存在令牌、密钥、证书或设备标识；
- Git 历史只包含审核后的源码与文档；
- README 中没有把离线通过表述为真机成功。

## 结果解释

- `ok: true` 只表示相应离线检查通过。
- 代码签名、设备安装、热更、存档安全、真实帧率和长期稳定性不在自动测试范围内。
- 真机结果必须单独记录，不能由解析器或打包器的成功推导。
