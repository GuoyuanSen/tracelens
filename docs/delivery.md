# 离线交付与企业准入检查

适用于 Local ZIP 和标准 Team ZIP 的交付验收。先由发布方通过组织认可的独立渠道交付版本、平台、完整 ZIP 的 SHA-256 和来源记录。接收方在隔离机上核对，来源不明、摘要不符或缺少所需授权时停止安装。包内清单只能检查文件一致性。请勿执行来源不明的包来验证其自身。

## 接收一份全新副本

1. 预置 Python 3.9+（含 SQLite、zlib 和标准库），准备仅当前账号可用、支持硬链接的临时空间。关闭不必要的外网访问。将已核对的 ZIP 解压到空目录，进入有 `DELIVERY.json` 的那一级。还不要生成账号、配置、缓存或改动目录内容。
2. 执行下列命令。Windows 可用 `py -3` 代替 `python3`。输出为一行 JSON。若要留档，写到解压目录以外的受控位置。
3. 核对 `edition`、`version`、`files`、`manifest_sha256`、环境和两份 `runs`。读完下方人工检查项后再决定能否进入试点。交接时保留每轮结果，不能只选耗时最短的一次。

```sh
python3 -ISB scripts/delivery.py inspect
python3 -ISB scripts/delivery.py drill --copies 2 --cases 32
python3 -ISB scripts/delivery.py gate --copies 2 --cases 32
```

| 命令 | 检查范围 | 如何判断 |
| --- | --- | --- |
| `inspect` | 解压目录中每个清单文件的字节数和 SHA-256、版本和版本专属入口、直接依赖、示例配置、第三方声明 | 缺项、额外文件、链接或内容不一致时停止。请重新解压，勿删除已有工作区 |
| `drill` | 先执行同样的静态检查，再为每一轮重新复制程序、创建临时目录、启动独立 Python 进程 | 每轮都须完成安装、用户操作、故障拒绝、恢复、旧表升级、重启和回退 |
| `gate` | 同样执行全部演练，并要求企业准入证据 | 工具没有组织审批权限，也不访问签名设施。技术检查成功后仍以 `external_review_required` 和退出码 1 阻断自动放行 |

退出码 0 和 `ok=true` 只说明指定的技术检查完成。退出码 1 表示检查失败、未完成或准入受阻，查看 `stage`、`error`、`attempt` 和已完成的轮次。退出码 2 表示参数错误。`admission.allowed` 单独表示能否自动放行。`admission.blockers` 列出未决项，`admission.checks` 说明需补充的证据。工具对未独立核验的项目保留 `not_verified`，不接受凭据、证书、工作区、数据库地址或手动放行参数。

## 离线物料

每份 ZIP 的 `DELIVERY.json` 由打包时的实际内容生成。`files` 覆盖除清单自身以外的全部成员，`entrypoints` 列出启动、验收、恢复与压测入口。`dependencies` 给出当前前端版本、第三方声明位置和部署依赖。Team 的 `base`、`direct`、`images` 分别取自 Dockerfile 和各 Compose 文件。清单不包括目标机已安装软件、容器层、传递依赖和桌面内嵌运行时。另行核对最终物料清单和许可。清单最大 1 MiB，最多 2048 个成员，单文件不超过 32 MiB，合计不超过 256 MiB。

| 范围 | 接收方准备 | 运行文件 |
| --- | --- | --- |
| 两版通用 | 支持 ES 模块的浏览器。CLI 使用 Python 标准库 | `tracelens/`、本地静态资源、Cytoscape.js 及[随包声明](cytoscape-LICENSE.txt)、`scripts/delivery.py`、`scripts/delivery_drill.py`、`scripts/reliability.py`、`scripts/workspace_backup.py` |
| Local | Python 3.9+，直接运行不需 pip | `run.py`、`start.bat`、`start.command`、`.env.example`、`pyproject.toml` |
| 标准 Team | Docker、Compose v2、Bash、预构建应用镜像及 Caddy 镜像 | `START-HERE.md`、`compose.yaml`、`Dockerfile`、`deploy/`、`tracelens/team.py`、登录页和账号脚本 |
| Team 扩展 | 按部署方案另备 PostgreSQL 17、集群、Helm、监控及认证服务所需物料 | `compose.postgres.yaml`、`compose.cluster.yaml`、`compose.monitoring.yaml`、`deploy/helm/`、`monitoring/`、`pgschema.json` 和迁移程序 |

### 启动前的现场核对

- **Local** 在隔离机用 `python3 run.py --data-dir ../trial-data --port 8766` 指向预先确认未使用的新路径。确保未继承真实连接设置，只在本机回环地址访问。进入合成演练，完成一次调查、加记录、刷新和[运行诊断](readiness.md)。按[本机指南](local.md)处理端口或启动问题。
- **Team** 的默认 Dockerfile 会安装 Waitress、PyJWT 的 crypto 扩展、psycopg 的 binary 扩展与 psycopg-pool。请由获授权构建方在受控环境按清单制备目标架构的镜像，检查传递依赖、软件来源和镜像摘要。随 ZIP 移交匹配的应用、Caddy 和所选扩展镜像归档及独立摘要记录。纯离线部署前先校验并在隔离主机导入这些镜像。仅有 Team ZIP 无法在空白离线主机上完成镜像构建。
- 参考[私有部署](deployment.md)在**单独的试点目录**配置环境和独立账号。预先核实本机有 `caddy:2-alpine`，账号脚本也依赖这个标签。准备管理员和普通成员，禁止共用账号。初次保留回环绑定、HTTPS 和空的外发设置。由运维配置受信任的根证书和站点名，检查网络出口策略、角色、会话失效、只读限制和卷权限。不同试点使用不同的 Compose 项目名和全新卷。
- 对标准 Team，可在试点目录增加如下 `offline.yaml`，将 `TRIAL_APP_IMAGE` 设为已核验且本机已有的应用镜像标签。启动前用 `docker compose -p tl-trial-a -f compose.yaml -f offline.yaml config --quiet` 检查配置，用 `docker compose -p tl-trial-a -f compose.yaml -f offline.yaml up -d --no-build --pull never --wait` 启动。镜像缺失时停止。按组织要求在第二个隔离环境独立执行，避免复用端口、卷和数据。不要将试点项目名套用在升级中的部署上。

```yaml
services:
  app:
    image: ${TRIAL_APP_IMAGE:?需要已核验的本地镜像}
    pull_policy: never
  gateway:
    pull_policy: never
```

## 演练结果与限制

每轮在独立副本中读取对应版本的静态资源映射，进入合成模式，调查文档测试地址，写入记录并读取工作台、收件箱、运营概览和运行诊断。检查表结构和脱敏报告。`install.readiness` 保留原有正常、需关注与未知计数。新库缺少业务记录时未知项应保留。Team 通过进程内 WSGI 请求模拟网关确认账号后的登录，实际核对两账号隔离、会话令牌、降权撤销、只读导出拒绝、退出以及恢复后的组织和成员权限。没有启动网关、认证提供方、后台调度或模型。

- **恢复与故障**　用[冷备工具](backup.md)备份并独立复验，备份后再写一条记录。修改副本内容但保留原摘要，并尝试恢复到已有目录，两次都必须拒绝且不覆盖。正常恢复到另一个新路径，逐文件比对，重开并核对调查详情和备份前记录。POSIX 权限检查只针对演练文件，Windows ACL 和实际加密状态须另查。
- **升级与回退**　另建尚无记忆索引的历史表结构，Team 同时保留另一个账号和共享库。只在恢复副本上启动目标应用，核对首次索引和重启后的全量快照数、档案摘要、旧快照读取和新记录写入。再次恢复升级前备份，核对每个文件、旧表结构与新增记录缺失，确认原目录未改动。未执行历史安装程序，`historical_binary=false`。
- **测量**　`--copies` 为 2–5，`--cases` 为每轮 1–1000 份单快照旧档案。每轮记录安装与用户操作、备份、恢复、升级、重启和回退的毫秒数，以及文件数、工作区和归档字节数。每轮最多 180 秒。`install.snapshot_sha256` 汇总各文件摘要，独立轮次出现相同的合成工作区时停止。报告同时记录运行时刻、操作系统、架构、逻辑处理器数、Python 和 SQLite 版本。组织复测请固定制品、参数、CPU、内存、磁盘和并发，注明缓存状态。需要并发读写和延迟分位数时，按[隔离压测](reliability.md)使用同一组参数重复执行。测量不能推算生产吞吐、可用性或恢复承诺。
- **隔离**　CLI 不连接现有服务，不读取主机证书、不读取真实账户配置。子进程使用空白主目录、受限环境、指定临时库和 Python 审计钩子，结束后清理。该机制用于防止误接真实数据，不能替代操作系统隔离。演练前先按组织要求断开外网。

## 现场升级与退回

1. 按[升级指南](upgrade-v3.md)记录当前程序、镜像摘要、配置版本、数据路径、卷、租户、权限和待办基线。保存可运行的原版本及其配置。约定允许丢失的写入量、最长停机时间和回退负责人。
2. 停止新写入、MCP、订阅、通知和调度。排空任务，记录结果不明的外部请求。保留同一时点的完整数据和配置。SQLite 使用[备份、验证与恢复](backup.md)三步，标准 Team 连同全部账号和隐藏的共享库一起保存。另备环境文件、网关账号、证书、密钥和卷。ZIP **未加密**，须置于受控加密存储。
3. 只在隔离恢复副本进行首次升级。检查表结构、账号隔离、权限撤销、归档数、旧档案、关联任务、审批和审计。重启复核并计时。第二次从独立副本重做。任何数据差异、授权异常、关键未知项或超过约定窗口都应停止切换。
4. 回退先停写并保留故障现场，换回匹配的旧程序和同一时间点的完整备份，另存升级后的新增记录待人工核对。不要用旧程序直接打开已升级的库。复核回滚期间的撤权、令牌、租约、通知和外部执行结果，防止旧权限复活或重复发送。经授权后分阶段恢复访问和调度。
5. PostgreSQL、集群和 Helm 需另行验证一致性备份、初始化、租户隔离、Web/Worker 同版切换与恢复。参见[租户管理](tenants.md)、[集群](cluster.md)、[云原生运维](kubernetes.md)。SQLite 演练不覆盖这些环境。

## 准入与支持交接

| 检查项 | 负责人及留存依据 |
| --- | --- |
| 来源、配置与实际部署 | 运维核对目标平台、摘要、部署拓扑、允许连接、身份与审计。保留脱敏配置差异及两轮环境记录 |
| 凭据保护 | 安全负责人核实凭据托管、访问权限、轮换和撤销。应用保存的密钥可能为明文，需要加密存储和限制主机访问 |
| 备份保护与容量 | 运维核实加密介质、密钥分离、访问日志、保留与销毁、异地恢复、实测丢失窗口和恢复时间 |
| 支持 | 双方书面明确支持主体、接收渠道、时间、严重程度、响应目标、升级联系人、维护期限和停止支持安排。缺协议时不承诺服务等级 |
| 产品许可与第三方条件 | 权利人和法务分别确认使用、修改、部署范围、再分发和第三方声明义务。随包第三方声明不能替代产品授权。本工具不选择许可 |
| Windows | 发布方单独确认发行证书，逐一查验主程序、MCP 和最终安装包的发布者、有效签名及时间戳。无证书、未签名、仅有摘要或未验证均不可标记通过 |
| macOS | 分架构记录发行身份、应用签名与分发策略检查，再核对最终制品对应的 Apple 公证结果和票据。临时签名、本地预检、跳过或未验证均不足以确认公证。见[签名指南](signing-guide.md) |

人工审查按交付平台记录适用范围、证据编号、复核人、时间、未决项与有效期。仅交付 ZIP 时，另记桌面包未在范围内，不能据此标为签名通过。支持排障只提供必要的版本、环境、摘要、固定错误码、轮次、阶段计时、复现步骤和经审核的脱敏报告。禁止附带私钥、证书口令、账号清单、环境文件、原始调查或工作区备份。工具不会发出支持请求。

## 源码复核

在完整源码目录中可加 `--edition Local` 或 `--edition Team` 预演，输出标为 `checkout_preview`。源码预演没有核验实际 ZIP。Node 脚本在独立临时目录运行打包脚本，检查两版 ZIP 实际成员与各自的 CLI。仅验收命令行可使用 `--cli-only`，此时 Chrome 项标为未验证。默认模式需要[已备好的测试环境](development.md)和 Chrome，还会用独立 Chrome 会话检查恢复后的诊断筛选、刷新和导出。页面资源来自解压目录，API 通过进程内管道传给合成应用。

```sh
python3 -B -m unittest discover -s tests -p 'test_delivery.py' -v
node scripts/verify_delivery.cjs --cli-only
NODE_PATH=build/qa/node_modules node scripts/verify_delivery.cjs
```
