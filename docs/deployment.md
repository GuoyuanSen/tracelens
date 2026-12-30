# TraceLens Team 私有部署

适用于可信内网的小团队。每位成员在浏览器通过 HTTPS 登录。管理端固定 TDP 和可选模型服务地址，账号分别保存 API 凭据、演练模式、证据和查询进度。Local 版继续使用原启动脚本，原有本机档案不会自动上传。

## 从 v3.1.0 以前的版本升级

先停写和调度，备份私有工作区、配置与共享协作数据。SQLite 首次启动在共享协作库中创建补证表。PostgreSQL 先执行目标版本的初始化任务，核对 `inc_supplements` 的租户隔离与索引，再更新同版 Web 和 Worker。保留原目录、桌面应用标识和 MCP 配置。

用演练工单验证负责人派发、接收人办理、同名跨租户隔离和撤权后的行为。旧工单不会自动生成补证请求。回退时请恢复同一时点的应用及私有、共享数据。[完整升级步骤](upgrade-v3.md) · [补证记录共享范围](handoffs.md)

## v3.0.0 升级

先按照[3.0 升级与回退](upgrade-v3.md)停写并备份，保留原有数据目录、账户和 MCP 配置。SQLite 首次启动初始化，PostgreSQL 先执行本版初始化任务，再更新全套 Web 和 Worker。请在隔离工作区验证运营概览、个人权限、复核流程和运行诊断后再恢复调度。

## v2.9.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.9.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。原有深链、个人配置和历史记录继续使用。

## v2.8.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.8.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

## v2.7.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.7.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

## v2.6.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.6.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

## v2.5.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.5.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

## v2.4.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.4.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。历史权限原样保留。团队成员目录仍遵守原有管理员边界。

## v2.3.0 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.3.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。历史台账继续保留，首次进入资产治理时按当前工作区已有记录汇总。

## v2.2.2 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.2.2 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。新建变更观察表 inc_changes，旧模拟记录不会被当作真实回执。

## v2.2.1 升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.2.1 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。集成配置文件由部署方单独提供，按租户、账号和来源授权。

## v2.2.0 升级

升级前停写、暂停调度并[备份](backup.md)私有工作区和共享协作数据。SQLite 首次启动自动建表。PostgreSQL 先运行 v2.2.0 初始化任务，核对私有表 `inc_rollout_runs`、`inc_rollout_templates` 和索引，再部署同版 Web 和 Worker，避免新旧进程混用。保留原数据目录和 MCP 配置。回退时同步恢复应用与同一时点的私有和共享数据。

使用合成演练验证[模拟计划与审批](rollouts.md)。Team 发起人需要调查和自动化权限以及负责人资格，审批人需要独立的审批角色。此版本无需生产凭据或执行节点。

## v2.1.2 升级

暂停写入和定时任务，[备份](backup.md)私有工作区和共享协作数据。SQLite 首次启动建表。PostgreSQL 先用 v2.1.2 的初始化任务创建私有表 `inc_recurrences` 和 `inc_exceptions` 及索引，再更新所有同版 Web 和 Worker。不要混跑不同版本。回退需同步恢复应用和同一时点的两类数据。

保留原有用户目录和 MCP 配置。以往手工记录的风险接受和误报没有审批期限，请逐条复核，需要纳入到期管理时先恢复为未结状态，再发起限期申请。验证升级可按[演练指南](governance.md)检查复发和审批，Team 请提前准备独立审批人。

## v2.1.1 升级

停止写入与定时调度，备份个人工作区和共享协作数据。SQLite 启动时自动建立整改工单表。PostgreSQL 请先执行本版初始化任务，确认私有表 `inc_repair_orders` 已创建，再更新全部同版 Web 和 Worker。请避免新旧版本混跑。回退时请恢复同一时点的应用、私有工作区和协作数据。

使用合成数据做[工单演练](repairs.md)，分别验证发起人和受派人权限。站内 SLA 提醒依赖原有调度以及调查和自动化权限，工作区离线或暂停调度时，送达可能延迟。无需额外模型服务。

## v2.1.0 升级

先停写并[备份](backup.md)。SQLite 在首次启动时创建四张私有业务表。PostgreSQL 先运行新版初始化任务，再更新同版 Web 与 Worker，勿混用旧版进程。初始化会为 `inc_vulns`、`inc_vuln_assets`、`inc_vuln_history` 和 `inc_vuln_feed` 配置行级隔离与额度计量。

默认不联网同步漏洞情报。需要按次同步时，在 Compose 环境或 Helm 的现有策略 Secret 中设置 `TRACELENS_VULN_SYNC=1` 并重启服务。先用合成数据验收账号隔离和报表，再接入已获授权的报告。详见[治理指南](vulnerabilities.md)。

## v2.0.0 升级

1. 暂停原有调度，停止写入，按[备份与回退指南](backup.md)保留程序、配置和完整数据。避免新旧 Worker 混用。
2. SQLite 首次启动会建立处置和策略表。PostgreSQL 先按[多租户部署指南](tenants.md)运行新版初始化任务，确认完成后再启动同版 Web 和 Worker。Helm 部署请同步升级镜像和 Chart。
3. 使用演练工作区检查[处置验证](remedy.md)和[策略审批](autonomy.md)。策略默认关闭。只有需要跨客户运营时才配置[客户授权](mssp.md)。启用前逐户核对身份、期限和导出范围。
4. 回退前暂停运行中的策略并停写。旧版无法读取新增策略，请恢复升级前的程序和匹配的备份。

## v1.4.0 事件中心升级

更新前先停写并备份整个工作区。SQLite 自动增加事件相关表。PostgreSQL 初始化任务增加六张带行级隔离的业务表，保留已有档案和套餐。原数据首次进入事件中心时分批索引，新增索引会占用存储。详见[事件中心指南](incidents.md#升级)。

## v1.3.0 运营管理

[套餐、订阅与用量](saas.md)适用于 PostgreSQL Team、Compose 集群与 Helm 部署。升级前备份并执行新版数据库初始化。标准 SQLite Team 保持原有账号和工作区行为。

## v1.2.0 云原生部署

Team 包中的 [Helm Chart 与监控指南](kubernetes.md) 适用于需要按角色扩缩容的团队。现有 Compose 集群可以选用随包 Prometheus 配置。SQLite 与单实例部署沿用原有入口。

## v1.1.2 多节点部署

需要共享会话和任务接管时，同一个 Team ZIP 可通过独立的 [集群部署入口](cluster.md) 启动。默认包含双 Web、双 Worker、一个网关和 PostgreSQL。不要与旧实例同时运行调度器。

## v1.1.1 选择部署方式

同一个 Team ZIP 支持两种方式。下文默认使用 SQLite，适用于单组织。已有用户沿用原 Compose 文件和数据卷即可。需要服务多个组织时使用[PostgreSQL 企业部署指南](tenants.md)，先创建独立平台管理员和数据库密钥。原有部署切换存储时先[停服迁移](tenants.md#停服迁移)，切勿在同一项目同时启动两种应用。

## v1.1.0 企业身份与升级

默认使用本地账号登录。首次部署和升级均请核对 `TEAM_REVIEW_ADMINS`，该名单也将获得组织管理权限。配置企业登录时先保留应急管理员，按[单点登录、旧账号绑定和授权指南](identity.md)验证后再切换模式。

已有部署请先[停服备份](backup.md)，保留原有环境文件、账号、证书、卷和 Compose 项目名。同时更新应用、网关与 Compose，执行 `docker compose up -d --build --force-recreate --wait`。旧的浏览器认证需要重新登录。先核对历史档案、审批、角色与 MCP 接入，再开放给其他成员。

## 在部署主机上启动

准备 Docker Engine 和 Compose v2 或更新版本。以下操作在包含 `compose.yaml` 的目录执行，首次构建需要获取 Python、Waitress、PyJWT 及其加密依赖和 Caddy。先用默认的回环地址体验。

```bash
cp deploy/team.env.example .env
bash deploy/add-user.sh alice
docker compose up -d --build --wait
docker compose cp gateway:/data/caddy/pki/authorities/local/root.crt ./deploy/root.crt
```

- 第一条命令仅用于首次初始化，已有配置时保留原文件。Windows 可在 Git Bash 或 WSL 中执行。
- 账号以小写字母开头，最长 32 位，可含小写英文字母、数字、下划线和连字符。脚本提示两次输入口令，仅将 bcrypt 哈希写入 `deploy/users`。不要提交、分发或打包这个文件。
- 默认使用 Caddy 内部 CA。由管理员核对并通过可信渠道分发公开的 `root.crt`，在访问端按组织策略信任该 CA，或由管理员替换为内网已信任的证书。保护好证书卷中的私钥。不要忽略证书警告。
- 在部署主机打开 **https://localhost:8443**，使用新账号登录。初始地址为空，点击 **自主调查 → 进入演练** 即可使用合成案例。使用后请从顶栏退出。若使用共享设备，还请结束身份源会话并关闭隐私窗口。

## 开放给内网成员

在 `.env` 中将 `TEAM_HOST` 改成访问者实际使用的内网 DNS 主机名，不含协议和端口。`TEAM_BIND` 设为部署主机的指定内网地址。仅向授权网段开放 `TEAM_PORT`，默认 8443。访问域名、端口和 Origin 必须与配置一致。示例使用文档保留地址。

```dotenv
TEAM_HOST=tracelens.intra.example.com
TEAM_BIND=192.0.2.10
TEAM_PORT=8443
TEAM_TDP_URL=https://tdp.intra.example.com
TEAM_AI_URL=
```

`TEAM_TDP_URL` 为 TDP 的 HTTPS 根地址。`TEAM_AI_URL` 可留空，启用时填 HTTPS 模型基础地址。未设置的服务禁止连接。修改 `.env` 后运行 `docker compose up -d --build --wait`。成员首次连接时在“连接设置”填写自己的 Key 和 Secret。切换目标地址后必须重新填写对应密钥，服务不会将原地址的凭据自动带到新地址。

如 TDP 或模型使用内部 CA，可以通过 `compose.override.yaml` 给 app 服务挂载包含所需信任链的 PEM 文件。这里的 CA 用于出站 API 请求，与浏览器访问网关使用的证书无关。

```yaml
services:
  app:
    volumes:
      - ./deploy/upstream-ca.crt:/etc/tracelens/upstream-ca.crt:ro
    environment:
      TRACELENS_CA_FILE: /etc/tracelens/upstream-ca.crt
```

## 多实例与微步情报

v0.7 的默认实例继续读取 `TEAM_TDP_URL`。若需要添加分支平台，请更新部署主机的 `.env`，为附加实例设置 HTTPS 根地址允许列表。使用自己的内网地址替换示例。

```dotenv
TEAM_TDP_URLS='["https://branch-a.intra.example.com","https://branch-b.intra.example.com"]'
TEAM_THREATBOOK_ENABLED=0
```

重建服务后，用户可从数据源中心选择管理员允许的地址并设置自己的凭据。用户之间不会共享凭据、情报或查询额度。地址移出允许列表后，新请求将被拒绝，请手动选回其他实例。

微步云情报默认关闭。管理员在获得使用和出站授权后可设 `TEAM_THREATBOOK_ENABLED=1`，重建应用容器。用户还需单独配置自己的 API Key，并确认每次外部查询。只允许访问 `api.threatbook.cn` 的固定查询接口，不需要对外开放额外的入站端口。详见[数据源与融合规则](intelligence.md)。

## 接入 MCP 客户端

升级至 v0.5 时同时更新 `deploy/Caddyfile`、`compose.yaml` 和应用，重建网关和应用。`/mcp` 仅接受当前账号签发的独立 Bearer 令牌，Caddy 不将浏览器身份头传入此入口。其余站点和 `/api/mcp/*` 管理路径由浏览器会话和防跨站令牌保护。

用户需在管理中心明确启用 MCP，选择工具、创建令牌并授权数据来源。不要在反向代理或网关日志中记录 Authorization、请求正文和响应正文。请保留站点 HTTPS、Host 和 Origin 检查。MCP 接口未提供 OAuth 登录，客户端需能发送 Bearer 请求头。见[MCP 接入手册](mcp.md)。

## 持续值守和通知

Team 随应用服务定时复查，浏览器退出后仍会继续。更新到 v0.4 时请同时更新 `compose.yaml`、`deploy/gateway.sh`、应用和网关容器。网关读取 `deploy/users` 并在 `roster` 卷发布账号名称，应用不会读取密码哈希。工作区和通知订阅按账号隔离。移除账号并重建网关后，该账号不再发起新的值守复查，已在进行的查询可能完成。恢复同名账号会重新启用原任务。

通知默认关闭。管理员可在部署主机的 `.env` 中设置 `TEAM_WATCH_HOOKS`，为每个账号分配可选目的地址。以下仅展示 JSON 格式，示例域名不会接收通知。

```dotenv
TEAM_WATCH_HOOKS='{"alice":{"webhook":"https://receiver.example.com/tracelens"},"bob":{"feishu":"https://open.feishu.cn/open-apis/bot/v2/hook/EXAMPLE"}}'
```

通道名为 `wecom`、`feishu` 或 `webhook`。地址含密钥，请限制 `.env` 和容器管理权限，不要将解析后的 Compose 配置发到聊天或日志。更新后重建应用容器，用户还需要在值守中心确认渠道并订阅具体任务。未分配的账号无法自行设置出站地址。详见[值守说明](watch.md)。

## 账号和升级

- 增加账号时执行 `bash deploy/add-user.sh bob`，然后执行 `docker compose up -d --force-recreate gateway`。停用普通成员时先在企业管理中停用，以撤销会话及旧 MCP 令牌，再按需从 `deploy/users` 移除该行并重建网关。已开始的只读任务可能继续运行到停止条件。
- 账号名也是数据目录的标识。删除账号不会清除存档，不要把已有账号名分配给其他人。改密时为原账号替换哈希，重建网关。
- 升级前等待调查结束，停服并备份 `workspaces`、`certificates` 两个命名卷、`.env` 和 `deploy/users`。在同一目录使用新版源码，保留上述文件和 Compose 项目名，再运行 `docker compose up -d --build --wait`。如解压到不同目录，需继续指定原来的 Compose 项目名。
- `docker compose down` 停止并移除容器，保留命名卷。避免使用删除卷的参数。数据卷中含明文 API 配置和调查证据，应限制宿主机访问并对磁盘及备份加密。

## 服务边界

网关仅在 `POST /auth/local` 采用 [Caddy Basic Auth](https://caddyserver.com/docs/caddyfile/directives/basic_auth)，认证后用[反向代理](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)重写账号头并移除浏览器认证头。应用仅监听挂载在两容器间的 [Waitress Unix 套接字](https://docs.pylonsproject.org/projects/waitress/en/stable/arguments.html#unix-socket)。不要共享套接字卷、额外映射后端端口或直接把本地版暴露到网络。

应用按账号隔离工作区，不同用户之间不共享档案。部署主机管理员能访问所有数据。支持企业登录、组织权限和安全审计。标准模式使用单组织单实例。多租户请启用 PostgreSQL，可选单实例或集群模式。请勿直接开放到公网。

## 升级到 v0.6

保持原有项目名、工作区卷、网关用户清单、证书和数据路径。升级前停止正在写入的进程并备份数据卷。首次恢复工作区会为 v0.4 和 v0.5 的证据快照补建索引。索引和知识仍保存在各账号的 SQLite 文件中，服务管理员应限制卷和备份的访问权限。现有 MCP 工具清单不会自动增加记忆权限。

## 第三方报告与日志网关

v0.7.1 默认关闭所有新增外部连接。OneDNS、OneSEC 与通用 EDR 文件导入无需开放网络。按账号、当前 TDP 地址隔离数据。请勿把真实日志放入演练空间。

| 变量 | 默认值 | 作用 |
| --- | --- | --- |
| `TEAM_VIRUSTOTAL_ENABLED` | `0` | 设置 `1` 后允许配置 VirusTotal 已有报告查询，接收方为 `www.virustotal.com` |
| `TEAM_ABUSEIPDB_ENABLED` | `0` | 设置 `1` 后允许查询 AbuseIPDB，接收方为 `api.abuseipdb.com` |
| `TRACELENS_FEEDS` | 空 | 按需将 onedns、onesec、edr 或 enterprise 绑定到指定 TDP 与 HTTPS 网关 |

根据[网关示例](fusion.md#可选网关)准备 `.env`，在原 Compose 项目下重建容器。使用者在数据源页配置自己的 API Key，管理员开关不会自动查询。请检查[第三方许可与出站范围](intelligence.md#第三方已有报告)。升级前备份原卷和配置，沿用原项目名称，升级后按需勾选新增的只读 MCP 工具。

## TAXII 订阅

Team 默认不允许 TAXII 出站请求。获得出站授权后，管理员在部署目录的 `.env` 设置精确的 HTTPS API Root 列表，再用原 Compose 项目重建服务。地址不含凭据和查询串。

```sh
TRACELENS_TAXII_ROOTS='["https://taxii.example.org/api/"]'
```

账号分别在 **情报交换 → 情报订阅** 填写自己的可选 Bearer 令牌并选择可读集合。按账号、当前 TDP 范围和 API Root 隔离。禁止在地址中携带密钥。移除允许列表中的地址后，对应订阅不再发出请求。停用时建议同时移除订阅。请保护数据卷与备份，令牌按工作区保存在 SQLite 中。

仅需向获准的 HTTPS 服务器发出 GET 请求，无需开放额外入站端口。参阅[交换与订阅手册](exchange.md)。

## v0.8.0 升级

停止旧实例并备份工作区卷及部署配置，沿用原 Compose 项目名称和账号。更新源码与部署文件并执行 `docker compose up -d --build --wait`。首次打开工作区时自动增加协同调查与令牌授权表。没有额外消息队列、模型、数据库服务或对外端口要求。

协同任务由启动它的服务进程负责。浏览器离开页面不会中止服务端任务。运维升级前请检查正在运行或暂停的调查，进程退出后不会自动重放未确认的请求。初始安装不向外部模型发送证据。启用 AI 后使用者仍需逐次预览和确认。原有 MCP 权限策略保留，新增协同启停工具需要重新明确授权。

## 多模型允许列表

v0.8.1 保留 `TEAM_AI_URL` 作为原有默认模型的基础地址。专用模型通过 `TEAM_AI_URLS` 逐项配置，`TEAM_AI_INTERNAL_URLS` 只用于标记已允许地址中的可信内网端点。未标记的接收方不能用于“仅内网模型”团队。默认列表为空，不自动连接第三方服务。

```sh
TEAM_AI_URL=https://gateway.example.com/v1
TEAM_AI_URLS='["https://gateway.example.com/v1","https://inference.example.com/v1"]'
TEAM_AI_INTERNAL_URLS='["https://inference.example.com/v1"]'
```

请在部署目录 `.env` 中替换为实际批准的地址。完整匹配 HTTPS 基础地址，包含路径和端口，不包含密钥、查询参数或 `/chat/completions`。更改后使用原 Compose 项目重建容器。各账号自行设置模型 ID 与密钥。模型配置、调用统计和角色版本按账号隔离，原权限及旧连接保留。服务端始终复核接收方，移出允许列表后旧绑定无法继续发送。

升级前请停止旧实例，备份工作区卷与配置。恢复时保留项目名称和账号目录。模型测试需使用真实模式，每次核对预览后确认，测试可能消耗服务商额度。详见 [Agent 管理手册](management.md)。

## v0.8.2 升级

停止原实例并备份工作区、卷和部署配置，沿用既有账号和 Compose 项目名。重新构建并启动容器。首次打开工作区会添加回放、评分、案例和对比记录表，无需额外服务或端口。旧调查保留最终状态和已有日志，完整逐步回放从新版本创建的协同调查开始。请监控 SQLite 数据卷增长并按组织要求安排留存和备份。旧 MCP 权限不自动增加工具。

## v0.9.0 升级

停止旧版服务，备份完整数据卷和现有部署配置，保留 Compose 项目名、成员文件和数据卷。用 Team v0.9.0 更新应用、网关和 Compose 文件，按上文重新构建并启动。无需额外队列、数据库或端口。首次打开工作区会在现有 SQLite 中创建剧本、版本、触发器、执行缓存和授权表。

升级后先用一个测试账号打开“剧本中心”，从模板试跑，再检查原档案、回放和 MCP 权限。原有工具清单保持不变，启动和停止剧本需在签发令牌时分别授权。工作区间没有共享剧本库，跨账号复用请按[剧本手册](playbooks.md)导出和导入定义。

需要长期值守时保持服务运行，并确认相应账号、平台与任务仍启用。绑定定时任务前请核对是否允许刷新 TDP。自动触发不调用模型，不向平台写入数据。回退时先停止新版服务，使用与旧版匹配的配置和完整备份恢复。

## v0.9.1 升级与协作管理

1. 停止旧版写入，备份整个 `workspaces` 卷、证书、`deploy/users` 和 `.env`。保留项目名、账号标识、原数据卷和 HTTPS 域名。用 Team v0.9.1 包更新源码及 Compose、网关配置，避免覆盖自己的成员文件。
2. 在部署目录的 `.env` 加入 `TEAM_REVIEW_ADMINS=alice`，将示例换成实际已启用的账号。多个账号用英文逗号分隔。首次升级默认没有协作管理员。请只授权可信成员。已有角色分组保存在卷内，更换管理员名单不会删除已分配的其他角色。
3. 执行 `docker compose up -d --build --wait`。管理员打开 **协作中心 → 成员管理**，给分析员填写分组并勾选“安全分析员”，为复核成员勾选“审批人”。需要独立复核时请使用不同账号。分组和角色适用于本部署所有平台，任务按平台隔离。
4. 各账号进入同一平台，按[协作手册](desk.md)演练一次组内领取、补证和审批。配置外部渠道时仍沿用 `TEAM_WATCH_HOOKS`，每个账号需另行订阅。系统不会将任务意见或原始证据放进通知。

各账号的个人档案仍单独存储。新增的协作数据库位于卷内 `/data/accounts/.review.sqlite3`，原有工作区内保存相应的等待记录。应使用同一块持久化本地文件系统，单实例运行，备份时包含隐藏文件。不要只恢复其中一个数据库。停用账号后先检查尚未结束的分派或会签。禁止把旧账号名重新分配给其他人员。回退请停服后恢复与旧版匹配的完整备份和部署配置。

## v0.9.2 升级与团队模板

停服并备份完整工作区、Team 数据卷及现有配置，包含隐藏的 `.review.sqlite3` 文件。保留原 Compose 项目名、成员清单和数据目录，使用新版应用、Compose 与网关文件执行 `docker compose up -d --build --wait`。原有审批、剧本与 MCP 已保存的权限清单保留。新版会添加个人模板、收藏、安装来源、团队模板及统计索引。待办继续按原有身份和权限办理。

协作管理员仍由 `TEAM_REVIEW_ADMINS` 指定。团队模板要求作者以外的管理员审核，只有一名管理员时，可由普通成员提交、管理员审核。模板安装后重新配置角色和成员，再从草稿发布。未配置管理员时仍可使用本地和个人模板。无需启动额外的模板服务器。详见[模板市场与运营分析](operations.md)。

## v1.0.0 升级与工作台

先停服并[备份完整数据](backup.md)。使用原 Compose 项目名称及原部署配置更新应用、网关和 Compose 文件。请勿用示例配置覆盖已有账号。执行 `docker compose up -d --build --wait`，确认网关与应用健康后从原站点登录。

首次打开会在个人工作区增加视图和批量变更记录。通过设置图标进入“系统检查”，再核对旧档案、模板、待办和 MCP 授权。主页根据现有账号角色展示任务。管理员从设置进入“成员与权限”。没有新增对外端口、云端账号或外发目标。见[工作台指南](product.md)。
