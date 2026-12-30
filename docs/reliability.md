# 隔离压测、升级回退与 SQLite 恢复

从源码或包含演练工具的解压目录运行，使用 Python 3.9+ 标准库。以下三条命令只在临时目录创建合成 Local 工作区，结束后清理。无须启动现有服务、提供账号或指定数据目录。Windows 可将 `python3` 换成 `py -3`。

```bash
python3 -IB scripts/reliability.py load --cases 1000 --workers 8 --requests 500 --seed 42
python3 -IB scripts/reliability.py upgrade --cases 256
python3 -IB scripts/reliability.py recovery
```

每次执行输出一行 JSON。流水线同时检查退出码和 `ok`，退出码 0 表示通过，1 表示检查失败或未完成，2 表示参数有误。记录 `action`、`version`、`python`、`sqlite`、输入规模和耗时。报告不含原始档案、令牌、服务地址和临时目录。工具不接收远端 URL、数据库地址或已有工作区，忽略继承的 `TRACELENS_*` 与 `TEAM_*` 配置，不启动值守，不请求模型。命令行进程用 Python 审计钩子限制 SQLite 连接和网络访问。请在允许写临时文件的隔离主机上运行，压测还需要允许本机回环监听。

## 容量与并发

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--cases` | 100 | 1–10000 份档案，升级命令也支持。每份使用独立标识、一个快照和一条合成事件 |
| `--workers` | 4 | 1–32 个并发 HTTP 客户端 |
| `--requests` | 100 | 全部客户端合计 5–5000 次请求，至少等于客户端数 |
| `--seed` | 42 | 0–4294967295，控制档案选择和请求打乱顺序 |
| `--max-p95-ms` | 不设限 | 1–60000 的整数，整体 P95 超过该毫秒数时以 1 退出，`failed_checks` 包含 `p95_limit` |

脚本先批量写入工作区，启动实际应用建立索引，核对快照数和运行诊断中的表结构。随后在 `127.0.0.1` 随机端口启动临时服务。每组五个请求包含两次详情读取、一次列表读取、一次记忆概览和一次向同一档案追加唯一记录。最后一组按记录、详情、概览、详情、列表的顺序截取，再按种子统一打乱。请求经 Local 的来源与令牌校验，列表沿用最多 200 条的展示上限，概览核对全部索引。服务停止后重新打开数据库，逐条核对写入并检查 SQLite 完整性。

- `seed_ms` 记录造数时间，`index_ms` 包含首次应用初始化、索引和检查，`database_bytes` 是写入后个人库文件大小。
- `duration_ms` 只统计并发阶段。`successful_rps` 用通过响应校验的请求数除以这段时间。整体及 `routes` 中的 P50、P95、P99、最大值以毫秒计，包含失败请求，按排序后向上取整的序位计算。每次请求都新建连接，包含读完响应及业务校验的耗时。
- `failed` 和 `errors` 区分 HTTP 错误、连接错误与响应不匹配。`writes_match` 要求重启后实际记录与全部计划写入完全一致。任何请求失败、遗失或重复写入、校验失败都会使本轮失败。

建议在同一主机、Python 与 SQLite 环境中固定种子和请求数，先逐级改变档案规模，再固定规模改变并发数。每组重复多轮并记录差异。时间戳取运行时，线程调度和延迟会波动。此结果仅描述小型合成档案、同一工作区竞争写入及本机 HTTP 开销。请单独评估大型证据、真实代理、Team 多租户与 PostgreSQL 负载。

## 升级与回退

`upgrade` 在无记忆索引的最小旧表结构写入历史快照和含自由文本的旧视图。冷备后只在恢复副本上启动当前应用。分别在首次启动和重启后核对全量档案摘要、索引数量、视图布局及旧筛选词清除结果，再通过应用接口验证旧快照可读并新增一条记录。

回退会从同一份升级前备份恢复到另一个空路径，逐文件比对 SHA-256，用只读 SQLite 核对旧表结构、旧视图及新增记录缺失，确认原始目录不变。`upgrade_ms`、`restart_ms` 包含对应的核对时间，`rollback_ms` 包含解压、校验和文件比对。该演练覆盖旧结构兼容性，未运行历史安装包。真实升级仍需保留匹配的旧程序、配置和完整快照，按[升级指南](upgrade-v3.md)单独演练停服、切换与回退。

## SQLite 冷备与恢复

`recovery` 无额外参数。工具通过应用接口创建合成调查、整改工单和共享任务，备份 `cases.sqlite3`、`.review.sqlite3` 和 `config.json`。备份完成后在源副本添加记录、撤销工单。恢复到新目录时先比对文件，再启动应用检查演练身份、快照、工单状态和修订号、关联任务 ID，确认恢复目录中没有备份后的改动，源副本仍保持这些改动。报告区分 `backup_ms`（含内置校验）、`verify_ms`（独立复验）和 `restore_ms`（含文件比对）。

**回退会丢失快照之后的写入。** 实际操作前请先停写、暂停调度、保存故障现场，并核对期间撤销的授权与外部操作。工具生成的 ZIP 未加密。仅处理可信备份，摘要一致无法证明来源可信。请在限制访问的本地目录操作，预留压缩包及完整解压副本空间。

原有 [workspace_backup.py 操作说明](backup.md) 仍适用。如下为对已停写的隔离副本的命令格式，三个子命令均支持可选的 `--max-mib`。恢复目标必须事先不存在。

```bash
python3 -IB scripts/workspace_backup.py backup ./isolated-workspace ./cold.zip --max-mib 8192
python3 -IB scripts/workspace_backup.py verify ./cold.zip --max-mib 8192
python3 -IB scripts/workspace_backup.py restore ./cold.zip ./recovered --max-mib 8192
```

- `--max-mib` 是工作区解压总量上限，默认 8192 MiB，必须是正整数。按预先核实的大小和可用空间设置。配置和清单各限 8 MiB，最多 65536 个工作区文件。保留既有清单格式，支持未压缩和 Deflate 两种成员。
- 工具拒绝链接、特殊文件、未知成员、重复键、遗留事务日志和混合目录。核对文件大小与摘要，对私人副本执行 `integrity_check`、`foreign_key_check` 及核心表字段检查。新备份经过完整回读后才在同一目录创建最终文件，目标文件系统需要支持硬链接。恢复失败时不会用未验证数据替换已有目录。
- 标准 Team 请保留整个 accounts 目录。检测到账号子目录但缺少共享库时会拒绝备份或恢复。ZIP 不涵盖外部配置、证书、容器卷或 PostgreSQL，详见[备份与恢复](backup.md)。

## 桌面发行检查（完整源码，按需）

macOS 发行人员可在**隔绝外网**的构建主机上核对已签名的 `TraceLens.app`。仅接受公开的十位开发团队标识。证书签名、公证提交、装订和最终发布由独立的授权发行流程负责。此脚本不读取私钥、不搜寻证书、不提交应用，也不调用需要联网核对票据的 `stapler validate`。

```bash
python3 -IB desktop/check_distribution.py dist/TraceLens.app
python3 -IB desktop/check_distribution.py dist/TraceLens.app --team-id "$PUBLIC_TEAM_ID" --phase preflight --require
python3 -IB desktop/check_distribution.py dist/TraceLens.app --team-id "$PUBLIC_TEAM_ID" --phase distribution --require
```

1. 不提供 `--team-id` 时明确返回 `skipped`，不会启动平台工具。非 macOS 主机或缺少工具也明确跳过。默认跳过时退出 0，加 `--require` 则退出 1。指定身份后若签名缺失、为临时签名、团队不符、程序包不符或检查失败，退出 1。
2. 先用系统 `codesign` 递归验证签名、应用标识、Developer ID Application 证书类型和团队。默认 `--phase preflight` 调用 `syspolicy_check notary-submission` 做提交前检查。完成独立公证流程后，用 `--phase distribution` 对最终交付的应用副本运行系统分发策略检查。
3. `passed` 只表示所选本机检查通过。`submitted` 始终为假，`notarization` 始终为 `not_verified`。必须由发行人员单独核实对应制品的正式公证结果。Windows 与 macOS 可在获授权的专用构建机上按[发布方签名指南](signing-guide.md)选择性签名。默认构建不读取私有证书。

## 源码回归

```bash
python3 -B -m unittest discover -s tests -p 'test_reliability.py' -v
python3 -B -m unittest discover -s tests -p 'test_workspace.py' -v
python3 -B -m unittest discover -s tests -p 'test_desktop_distribution.py' -v
NODE_PATH="$PWD/build/qa/node_modules" node scripts/verify_reliability.cjs
```

浏览器检查需要本机 Chrome、Node.js 和已安装的 `playwright-core`，按[开发与测试](development.md)调整 `NODE_PATH`。它在独立临时浏览器中打开恢复后的历史时间线，检查原整改工单到共享任务的链接和刷新后的状态。服务端只用合成数据，浏览器拦截外部请求。桌面发行单测使用模拟的工具返回值，不对真实制品签名。
