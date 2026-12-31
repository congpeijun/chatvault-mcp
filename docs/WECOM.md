# 企业微信（WeCom）本地数据库解密

这是一条**实验性、构建限定**的 WeCom 本地数据库解密路径，不是企业微信官方 API，也不是 ChatVault 现有个人微信 MCP 查询器的别名。当前实机验证只覆盖：

| 项目 | 已验证值 |
| --- | --- |
| 客户端 | 企业微信 macOS `5.0.16`，build `91372` |
| 架构 | `x86_64` |
| macOS | `15.8.5`（24H350） |
| Mach-O UUID | `1E4CB524-C725-35ED-86B0-1A51EFF0D649` |
| 数据库格式 | WeCom wxSQLite3 AES-128-CBC，4096 字节页 |
| 验证日期 | 2026-12-31 |

其他 WeCom 版本、构建、架构和系统都不能据此推断支持。尤其不要把 issue #16 中其他构建的验证结果当成本机 5.0.16 的结果。

## 结论

- **有 16 字节 master key 时，可以解密真实库**：页解密、Page 1 校验、已提交 WAL 合并和整库写出已经实现并用真实数据验证。
- **自动取钥需要临时重签副本**：5.0.16 原应用的 Hardened Runtime/SIP 会拒绝 `task_for_pid`，即使使用管理员权限也会返回 `kern_return=5`。脚本不会关闭 SIP，也不会修改原应用。
- **不是一个通用的 WeCom 取钥器**：本仓库工具仅对上面列出的构建和 UUID 开启；旧版 `login_keys` 派生、其他版本的内部偏移和密钥来源都未验证。

## 数据布局

普通账号配置预期位于：

```text
~/Library/Containers/<WeCom-container>/Data/Documents/Profiles/
  <profile-id>/
    io_data.json
    Messages1/
      Info.db
      Session.db
      ...
    Contact/
      Contact.db
    ...
```

`<profile-id>` 是账号级私有标识，不应写入文档、日志或测试夹具。测试中的两个配置仅记为 `profile-1` 和 `profile-2`。

具体容器目录因账号路径属于本机私有信息，不在仓库中记录；工具会从 `~/Library/Containers/*/Data/Documents/Profiles` 中发现带 `io_data.json` 的 profile。本机上，profile 目录下 107 个 `.db` 文件都具有 WeCom wxSQLite3 加密页特征；其中 2 个 profile 分别为 54 和 53 个数据库。`io_data.json` 中的 `login_keys` 存在，但不能按 5.0.10 的旧方式直接派生本机 5.0.16 的数据库 master key。

## 加密格式

已验证的页格式与公开 wxSQLite3/SQLite3MultipleCiphers 算法一致：

- 每页 4096 字节；
- Page 1 保留 SQLite 头片段，不能直接当成普通 SQLite 文件；
- 页密钥由 `MD5(master_key || LE32(page_number) || "sAlT")` 得到；
- 页 IV 使用确定性的 LCG + MD5 派生；
- 普通页整页作 AES-128-CBC 处理，Page 1 需要重排 8–24 字节区域并恢复 SQLite 头；
- WAL 中的页使用对应的页号解密，合并已提交帧后再输出；
- 第 1 页存在不等于全部页都正确；应按文件校验 Page 1，并在需要时执行 SQLite 完整性检查。

这与 ChatVault 现有个人微信 SQLCipher 4（AES-256-CBC、32 字节密钥、HMAC）是**不同的格式**。不要把 `chatvault-mcp decrypt` 或 `chatvault_mcp.crypto.decrypt` 的 32 字节 SQLCipher 接口用于 WeCom。

## 验证过程

本次按以下顺序排查，失败步骤保留在此，避免后续重复试错：

| 阶段 | 操作 | 结果 |
| --- | --- | --- |
| 1. 客户端发现 | 检查 `/Applications/企业微信.app`、`Info.plist`、数据目录和数据库页头 | 确认 5.0.16/91372、x86_64、两个 profile 和 107 个加密库 |
| 2. 旧派生路线 | 读取 `io_data.json/login_keys`，尝试 5.0.10 风格的种子到 master key KDF 及多种大小端/哈希候选 | 本机两个 profile 的 107 个候选库首页均未通过 |
| 3. 原进程内存 | 尝试 LLDB/内存读取，再测试管理员权限下的 `task_for_pid` | Hardened Runtime/SIP 拒绝，返回 `kern_return=5`；`sudo` 不绕过 |
| 4. 钥匙串 | 只检查 WeCom 相关 Keychain 条目元数据 | 未发现可用的数据库密钥条目 |
| 5. 二进制分析 | 定位 `DbKeyManager` typeinfo/vtable（本构建 vtable RVA `0xdd04ce0`）并扫描运行对象 | 该路线在本构建未找到可验证密钥；不能把 vtable 扫描当成通用方案 |
| 6. 页加密入口 | 搜索 `sAlT` 常量，反汇编页加密代码 | 找到主可执行文件中的页加密函数 RVA `0x2edb28` 和 `0x2edc92`；x86_64 下第 4 个参数（`rcx`）指向 16 字节 master key |
| 7. 临时副本捕获 | 在明确授权后复制应用、仅对副本 ad-hoc 重签，用 Frida hook 上述两个函数，候选 key 用真实库 Page 1 校验 | 捕获 2 个 16 字节 master key，不打印、不落盘 |
| 8. 解密与检查 | 用捕获的 key 解密匹配数据库、合并 WAL、在临时校验副本移除缺少的分词器虚拟表后执行 `PRAGMA integrity_check` | profile-2 的 53 个库全部解密；profile-1 解出 1 个 Contact；共 54 个库结构检查通过 |
| 9. 清理 | 删除临时重签副本、输出日志和内存中的 key；保留/按需删除私有明文快照 | 原应用和 SIP 未修改，检查结束无残留副本进程 |

补充说明：

- 最初 hook CommonCrypto 的 `CC_MD5`/`CC_MD5_Update` 没有捕获到 24 字节 `sAlT` 输入；本构建实际页密钥派生走内部函数，因此最终采用内部页加密函数 hook。
- 失败候选只用于诊断，不会被保存。工具只接受通过至少一个真实 Page 1 校验的 master key。
- 测试期间发现 SQLite 系统库没有 WeCom 使用的 `icu`/FTS 虚拟表分词器。直接对 `Info.db`、`Session.db` 等执行 `quick_check` 会报 `unknown tokenizer: icu` 或 `SQL logic error`；这是检查器限制，不等同于解密错误。把这些文件复制到临时目录、只在校验副本中移除虚拟表声明后，完整性检查可以通过；原始解密文件不应为了检查而修改。

## 实际验证结果

验证环境为 macOS 15.8.5、x86_64、企业微信 5.0.16/91372、Python 3.13.13、Frida 17.32.3。

- 共捕获 **2 个** 16 字节 master key。
- `profile-2`：**53/53** 个数据库解密成功；其中 7 个在系统 SQLite 上需要上述分词器校验支架，批量结构检查最终 **53/53** 通过。
- `profile-1`：捕获的 key 匹配并解密了 **1/54** 个数据库（`Contact/Contact.db`）；其余 53 个库没有在该次会话中取得匹配 key。
- 合计 **54** 个真实数据库解密成功，均已通过结构完整性检查；`Messages1/Info.db` 和 `Messages1/Session.db` 属于已覆盖的 profile-2 数据。
- 该次验证没有启用 key 落盘，也没有输出聊天正文；验证完成后删除了临时重签应用副本。现在可用 `--keys-dir` 显式保存已验证 key。
- 解密快照是原始明文 SQLite。它**不是** ChatVault 的脱敏导出，不应放入仓库、云盘或共享目录。

## 脚本与代码

| 文件 | 作用 |
| --- | --- |
| [`src/chatvault_mcp/crypto/wecom.py`](../src/chatvault_mcp/crypto/wecom.py) | WeCom 页格式识别、password KDF、Page 1 校验、单页解密、整库解密和 WAL 合并 |
| [`src/chatvault_mcp/crypto/wecom_sync.py`](../src/chatvault_mcp/crypto/wecom_sync.py) | `keys.json` 持久化、数据库 catalog、快照状态和 WAL 增量同步 |
| [`tools/wecom_capture.py`](../tools/wecom_capture.py) | 精确构建门禁下的临时副本捕获工具；可用 `--keys-dir` 保存已验证 keys，可选单次解密；不打印 key |
| [`tools/wecom_sync.py`](../tools/wecom_sync.py) | 读取保存的 keys，对单个 WeCom profile 做全量/增量同步和轮询 watch |
| [`tools/wecom_timeline.py`](../tools/wecom_timeline.py) | 从已解密 profile 读取跨会话 timeline；支持时间范围、JSON 和只读计数 |
| [`tests/test_wecom_crypto.py`](../tests/test_wecom_crypto.py) | 合成 KDF 向量、页往返、错误密钥、WAL 合并和 SQLite 完整性测试 |
| [`tests/test_wecom_sync.py`](../tests/test_wecom_sync.py) | keys 文件权限/合并、全量同步、WAL 增量同步和无 key 跳过测试 |
| [`docs/WECOM.md`](WECOM.md) | 本文档 |

核心 API：

- `database_format(page)`：识别普通 SQLite、`wecom-wxsqlite3-aes128` 或未知格式；
- `derive_master_key(password)`：把已知构建的 16 字节 password 派生为 master key；
- `validate_wecom_key(master_key, page_one)`：只验证 Page 1，必须对每个数据库分别使用；
- `decrypt_wecom_page(master_key, encrypted_page, page_number)`：解密单个 4096 字节页；
- `decrypt_wecom_database(source_db, destination_db, master_key, apply_wal=True)`：整库解密并合并已提交 WAL，目标文件以私有权限原子写出。
- `WeComKeyStore`：读取和合并 WeChat 结构的 `keys.json`，key 为 16 字节（32 位 hex）；
- `WeComSyncManager`：扫描 profile、按数据库读取 key、比较 `.syncstate.json`、执行全量或 WAL 增量同步。

`tools/wecom_capture.py` 是开发期间临时捕获脚本整理后的版本。它包含本构建专用的页加密函数 RVA，必须与版本、构建、架构和 UUID 门禁一起使用，不能拆出来泛化到任意 WeCom。

开发排查期间实际查看过的参考脚本（均未复制进本仓库）：

| 来源 | 脚本 | 用途 |
| --- | --- | --- |
| `mcncarl/yichen-skills` issue/PR 相关 | `wecom_crypto.py` | wxSQLite3 页算法、KDF 和 WAL 行为核对 |
| `mcncarl/yichen-skills` issue/PR 相关 | `capture_key_macos.py` | 重签副本、Frida hook 和候选校验思路 |
| `mcncarl/yichen-skills` issue/PR 相关 | `scan_dbkey_manager_macos.py` / `scan_dbkey_manager_frida_macos.py` | `DbKeyManager` vtable 路线排查；本机未采用 |
| 公开 Gist `acmerfire/ab5b06394a26fada6ec283a812562031` | `wecom_crypto.py` / `wecom_export.py` | 5.0.10 页面格式、WAL 和导出流程对照 |
| 本项目临时脚本 | `/tmp/wecom_shadow_capture.py`（已收敛） | 实机逐项验证；仓库版本为 `tools/wecom_capture.py` |

实际使用的命令/工具包括：

- `objdump`、`nm`、`dwarfdump`：定位 `DbKeyManager`、`sAlT` 常量和页加密函数地址；
- `vmmap`、`lsof`：诊断原进程内存保护和副本打开的数据库句柄，不输出聊天内容；
- `codesign --force --deep --sign - --preserve-metadata=entitlements <临时副本>`：只对临时副本重签；
- Frida：通过 `uv run --with frida python tools/wecom_capture.py ...` 捕获页加密函数参数；
- `pytest`、`uv build --offline`：验证解密核心、WAL、隐私/GPL 检查和打包。

参考项目只用于核对协议和排查方向；本项目没有把其脚本直接复制进仓库。上游项目的许可证有使用范围限制，若要复用其源码，应先单独审查许可证。

## 使用方法

### 1. 先检查构建

在仓库根目录执行：

```sh
.venv/bin/python tools/wecom_capture.py --check
```

本机应输出包含以下内容的构建信息：

```text
wecom=5.0.16/91372 arch=x86_64 uuid=1E4CB524-C725-35ED-86B0-1A51EFF0D649 ...
```

`--check` 只读，不复制、不重签、不启动客户端。版本、build、架构或 UUID 不匹配时不要继续。

### 2. 捕获 keys（保存、单次解密或同时使用）

先退出原企业微信客户端（脚本不会自动退出，也不会修改原应用）。`frida` 不是基础依赖，使用 `uv run --with frida` 临时提供：

```sh
umask 077
out="$HOME/Library/Application Support/chatvault-mcp/wecom-verified-$(date +%Y%m%d-%H%M%S)"

uv run --with frida python tools/wecom_capture.py \
  --confirm-shadow-capture \
  --duration 60 \
  --decrypt \
  --output-dir "$out"
```

执行时：

- 工具会把企业微信复制到 owner-only 私有目录，只对副本做 ad-hoc 重签；
- 通过 Frida 启动副本，hook 本构建的两个页加密函数；
- 如果副本出现登录界面，需要你在本机手动登录；工具不会点击 UI、发送消息或修改原应用；
- 候选 key 必须通过真实数据库 Page 1 校验才会被采用；
- 捕获完成后会删除临时重签副本；`--output-dir` 保留为明文快照；
- 退出码非零表示没有取得可验证 key，或输出目录、构建门禁、清理步骤失败。

保存已验证 keys，供后续增量同步使用：

```sh
keys_dir="$HOME/Library/Application Support/chatvault-mcp/wecom-keys"
uv run --with frida python tools/wecom_capture.py \
  --confirm-shadow-capture \
  --duration 30 \
  --keys-dir "$keys_dir"
```

工具会按捕获到的 profile 写入 `keys-profile-<index>.json`，每个文件是类似个人微信的 `{ "<相对库路径>": {"enc_key": "<32位hex>"} }` 结构，权限 `0600`。捕获输出会显示 profile 编号；不要把 `--keys-dir` 放在解密输出目录或 WeCom 数据容器内。

如果只需要捕获和验证，不写 keys、不写明文：

```sh
uv run --with frida python tools/wecom_capture.py \
  --confirm-shadow-capture --duration 60
```

输出目录必须不存在或为空，且不能在 WeCom 容器或应用目录内。解密目录应保持 `0700`，文件保持 `0600`，验证完成后删除或移到受保护的本地私密位置。

### 3. 整体示例：保存 keys → 增量 sync → timeline

当前 WeCom 还没有接入个人微信那样的 `chatvault-mcp keys/sync/timeline` 主 CLI；`tools/wecom_sync.py` 实现了同样的 key 文件、快照状态和增量更新结构，使用轮询 watch。

```sh
umask 077
keys_dir="$HOME/Library/Application Support/chatvault-mcp/wecom-keys"
sync_out="$HOME/Library/Application Support/chatvault-mcp/wecom-sync-$(date +%Y%m%d-%H%M%S)"

uv run --with frida python tools/wecom_capture.py \
  --confirm-shadow-capture \
  --duration 30 \
  --keys-dir "$keys_dir"

# profile 目录包含 Messages1/Info.db；keys 文件名来自上一步输出的 profile 编号。
profile_dir="/path/to/WeCom/Profiles/<profile-id>"

.venv/bin/python tools/wecom_sync.py \
  --profile "$profile_dir" \
  --keys-file "$keys_dir/keys-profile-2.json" \
  --output "$sync_out"

# 后续重复执行同一命令：未变化库会 up_to_date，只有变化库或 WAL 会被更新。
.venv/bin/python tools/wecom_sync.py \
  --profile "$profile_dir" \
  --keys-file "$keys_dir/keys-profile-2.json" \
  --output "$sync_out"

# 持续轮询（不是原生 kqueue；默认 15 秒）
.venv/bin/python tools/wecom_sync.py \
  --profile "$profile_dir" \
  --keys-file "$keys_dir/keys-profile-2.json" \
  --output "$sync_out" \
  --watch --interval 15

# 读取同步结果；--output 是 profile 根目录
.venv/bin/python tools/wecom_timeline.py \
  --profile "$sync_out" \
  --limit 20
```

同步行为：

- 首次同步对缺失的库执行完整解密；
- 源库和 WAL 指纹未变化时返回 `up-to-date`；
- 源库不变但 WAL 变化时，只解密已提交的 WAL 页并增量应用到现有快照；
- 源库变化、输出缺失或 syncstate 失效时，对该库重新完整解密；
- `--force` 强制完整解密，`--core-only` 只同步 `Messages1/Info.db`、`Messages1/Session.db`、`Contact/Contact.db`；
- 每个明文库旁有 `.syncstate.json`，保存源库、WAL 和目标文件指纹，不保存 key 或聊天正文。

机器可读 timeline 输出：

```sh
.venv/bin/python tools/wecom_timeline.py \
  --profile "$sync_out" \
  --since 1767225600 \
  --until 1769903999 \
  --limit 50 \
  --json > "$sync_out/timeline.json"
```

只检查 schema 和消息数、不输出正文：

```sh
.venv/bin/python tools/wecom_timeline.py \
  --profile "$sync_out" \
  --count-only
```

timeline 字段包括时间、会话、发送者、`message_type`、`content_type`、分类、截断预览、内容字节数和 local/remote ID。5.0.16 的多数消息是 protobuf/JSON 富消息；示例只对已观察到的 `content_type`（文本、系统文本和常见卡片标题/正文字段）做明确标注的预览，未知类型保留为 `[unknown]`，不把它冒充完整客户端语义。发送者名称先取 `MESSAGE.extras` 的发送者字段，再尝试 `Session.db` 的 `USER.name`，否则显示稳定 ID。

输出仍可能包含真实聊天正文；`timeline.json` 和其他明文快照应保持 `0600`/`0700` 权限，并放在不共享的本机目录。

### 4. 已有 master key 时只解密

如果已经通过授权渠道取得 16 字节 master key，可以直接使用 Python API。不要把 key 放在命令行参数、shell 历史或聊天消息中：

```python
from pathlib import Path

from chatvault_mcp.crypto.wecom import (
    decrypt_wecom_database,
    validate_wecom_key,
)

source = Path("/private/path/to/Messages1/Info.db")
output = Path("/private/path/to/Info.db")
master_key = Path("/private/path/to/key.bin").read_bytes()

if len(master_key) != 16:
    raise SystemExit("expected a 16-byte WeCom master key")

with source.open("rb") as handle:
    page_one = handle.read(4096)

if not validate_wecom_key(master_key, page_one):
    raise SystemExit("key does not match this database")

details = decrypt_wecom_database(source, output, master_key)
print(details)
```

注意：

- 对每个数据库分别调用 `validate_wecom_key`；一个 key 不一定覆盖同一 profile 的所有数据库；
- 5.0.11/70742 的参考资料中，缓存的 16 字节值是 password，需先调用 `derive_master_key(password)`；
- 本机 5.0.16 页加密函数捕获到的是已经是 master key 的 16 字节参数，不能再对它重复做 password KDF；
- `decrypt_wecom_database` 会拒绝未知格式、非 4096 对齐、错误 key 和不可写目标，并合并已提交 WAL；它不会替你做 MCP 查询或发送。

### 5. 验证代码

```sh
.venv/bin/pytest -q tests/test_wecom_crypto.py
.venv/bin/pytest -q tests/test_crypto.py tests/test_wal_replay.py \
  tests/test_wecom_crypto.py tests/test_sanitization.py
uv build --offline
```

合成测试只使用虚构数据和测试 key。任何真实库、明文快照、密钥、账号目录和聊天内容都不得作为测试夹具。

## 安全与隐私边界

- 只处理你有权访问的本机账号数据；不要上传数据库、密钥、账号目录或聊天内容。
- 不关闭 SIP，不修改原企业微信应用，不修改系统安全设置，不自动退出原客户端。
- 不把 key 写入仓库、日志、shell 参数或测试夹具；捕获工具只在进程内存中使用 key。
- 临时重签副本和捕获日志应由工具清理；若中断，应手动确认私有临时目录已删除。
- 解密快照是明文聊天数据。检查、迁移或导出前要确认目标目录的权限和位置，完成后删除。
- 本路径不提供 WeCom 发送、网络访问、官方 API 登录、MCP 查询或消息写入。

## 已知限制

- 只验证了 macOS x86_64 企业微信 5.0.16/91372；其他构建即使都是 5.x，也可能改变加密函数、偏移或密钥来源。
- `0x2edb28` 和 `0x2edc92` 是当前构建的页加密函数 RVA；升级客户端后必须重新分析并重新记录 UUID。
- 同一 profile 内可能存在多个数据库 key；必须以每个数据库的 Page 1 验证为准，不能把一个 key 当成全账号通配。
- 本机 profile-1 的其余 53 个数据库没有在该次捕获会话中取得匹配 key；不要把 profile-2 的覆盖结果推广到所有 profile。
- `keys-profile-<index>.json` 使用捕获时的 profile 排序编号；增删 profile 后应重新确认编号和对应目录，不能只看文件名猜账号。
- WeCom 增量同步目前是独立的 `tools/wecom_sync.py`，不是 ChatVault 主 CLI；`--watch` 使用轮询，尚未接入原生文件事件或后台 daemon。
- WeCom 的 FTS/虚拟表使用自定义分词器。内置 SQLite 对这类库的 `quick_check` 可能失败；需要在校验副本上移除虚拟表声明后再做结构检查，或使用具备相应分词器的 SQLite。
- `decrypt_wecom_database` 输出的是原始 SQLite，还没有接入 ChatVault 的 WeCom schema 映射、隐私过滤、索引、MCP 工具或 CLI。
- 临时重签副本可能因客户端单实例、登录状态、系统策略或后续版本更新而启动失败；失败时不要关闭 SIP 或绕过系统保护，应保留失败结果并重新验证。

## 参考

- [mcncarl/yichen-skills issue #16](https://github.com/mcncarl/yichen-skills/issues/16)
- [mcncarl/yichen-skills PR #22](https://github.com/mcncarl/yichen-skills/pull/22)（提交 `72b3b64`，限定 5.0.11/70742 arm64）
- [acmerfire 的 WeCom 5.0.10 复现 Gist](https://gist.github.com/acmerfire/ab5b06394a26fada6ec283a812562031)
- 本项目的 [Safety and scope](SAFETY.md) 与 [Feasibility](FEASIBILITY.md)
