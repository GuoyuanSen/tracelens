![TraceLens · 威胁透镜，多 Agent 安全调查与运营平台](docs/brand/banner.png)

# TraceLens · 威胁透镜

**从告警研判到处置验证。** TraceLens 帮助安全团队把分散的告警整理成事件，沿资产时间线核查证据，按授权运行只读调查剧本，跟踪处置结果与复发。个人可离线演练，团队可在内网私有部署。

[下载 v2.0.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.0.0)　·　[自主安全运营](docs/autonomy.md)　·　[智能事件中心](docs/incidents.md)　·　[离线体验](#第一次调查)　·　[运营中心](docs/saas.md)　·　[Team 部署](docs/deployment.md)　·　[集群部署](docs/cluster.md)　·　[Kubernetes 与监控](docs/kubernetes.md)　·　[多租户与迁移](docs/tenants.md)　·　[企业登录](docs/identity.md)　·　[使用手册](docs/README.md)　·　[版本记录](CHANGELOG.md)

**20 个内置剧本**　/　**35 种工作流节点**　/　**90 个 MCP 工具**　/　**12 个合成评测案例**

![工作台演练。左侧按任务和时限筛选，右侧在同一屏核对判断、证据与审批意见](docs/workbench-v1.png)

## 下载安装

个人使用可直接下载安装包。使用源码或部署内网团队服务，请选择对应的 ZIP。

| 选择 | 适合谁 | 安装和启动 |
| --- | --- | --- |
| [Windows x64 · EXE](https://github.com/GuoyuanSen/tracelens/releases/download/v2.0.0/TraceLens-Windows-x64-v2.0.0-Setup.exe) | Windows 用户 | 运行安装向导，从开始菜单打开 TraceLens |
| [macOS Apple 芯片 · DMG](https://github.com/GuoyuanSen/tracelens/releases/download/v2.0.0/TraceLens-macOS-arm64-v2.0.0.dmg) | M 系列 Mac | 打开镜像，拖入“应用程序” |
| [macOS Intel · DMG](https://github.com/GuoyuanSen/tracelens/releases/download/v2.0.0/TraceLens-macOS-x64-v2.0.0.dmg) | Intel Mac | 打开镜像，拖入“应用程序” |
| [Local 本地源码版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v2.0.0/TraceLens-Local-v2.0.0.zip) | Windows、macOS、Linux，Python 3.9+ | 解压后运行 `start.bat`、`sh start.command` 或 `python3 run.py` |
| [Team 私有部署版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v2.0.0/TraceLens-Team-v2.0.0.zip) | 可信内网团队 | 管理员按[部署指南](docs/deployment.md)配置账号、HTTPS 和 Docker Compose |

桌面安装包已包含 Python。启动后在浏览器操作，请保留本机服务窗口。Local 源码版默认地址为 [127.0.0.1:8765](http://127.0.0.1:8765)。[本地配置与启动](docs/local.md) · [发布说明及 SHA-256](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.0.0)

> **签名与升级**　Windows 安装包未使用发行证书签名。macOS 采用临时签名，未经 Apple 公证。请按组织策略选择安装方式。升级前停止旧服务和 MCP 客户端，备份包含隐藏文件的完整工作区。本次仓库从 `tracelens-tdp` 改名为 `tracelens`。原数据目录、桌面应用标识和 MCP 配置保持不变。已有 Git 工作区可运行 `git remote set-url origin https://github.com/GuoyuanSen/tracelens.git`。切换 PostgreSQL 请先阅读[停服迁移说明](docs/tenants.md#停服迁移)。[备份、恢复与回退](docs/backup.md)

## v2.0.0 自主安全运营

从 **事件 → 体验合成事件** 开始。进入 **自动化 → 自主安全运营**，选择「未结高优先级事件」和「异常外连调查」，把总调查次数设为 1。核对审批快照，前往协作中心批准，再回到策略页点「立即检查」。在执行记录中回放每个步骤，核对结论引用了哪份证据。

策略默认关闭。每次执行均需人工批准，仅分析授权范围内已有的本地证据。内置的五个可选剧本没有网络查询或外部模型预算。策略可以暂停。审批过期、输入变化或执行失败时会停止继续派发。封禁、隔离和修复仍由人执行。[策略与审批指南](docs/autonomy.md)

| 你需要做什么 | 操作入口 | 结果 |
| --- | --- | --- |
| 确认风险是否仍在 | [事件 → 处置验证](docs/remedy.md) | 按资产分派，登记回执，区分持续出现、证据缺口与疑似复发 |
| 回溯资产行为 | [事件 → 攻击链与资产画像](docs/chain.md) | 按时间查看告警，区分原始证据与关联推断 |
| 追问研判依据 | [调查 → 调查助手](docs/copilot.md) | 按事件、IP 或域名提问，逐条查看引用，外部模型按次授权 |
| 汇报运营效果 | [分析 → 价值驾驶舱](docs/value.md) | 核对降噪、响应、复查和复发指标，导出脱敏汇总 |
| 服务多个客户 | [分析 → 客户运营](docs/mssp.md) | 多租户 Team 按客户授权汇总个人工作区，切换后办理任务 |

**从 v1.4.0 升级**　停服备份后更新程序。SQLite 首次启动自动建表。PostgreSQL 请先执行新版初始化任务，再更新 Web 与 Worker。[部署步骤](docs/deployment.md) · [版本记录](CHANGELOG.md)

## 智能事件中心

在顶栏打开 **事件**。队列按复核优先级排序。选择事件即可查看自动初判、支持与反向线索、采集缺口和建议。点击引用编号核对原始告警，也可以回到来源快照继续协同调查。

![智能事件中心，使用内置合成样例展示降噪、事件队列和判断依据](docs/incidents-v1.4.png)

| 操作 | 结果 |
| --- | --- |
| 同步告警 | 选择 1–5 台告警主机和时间窗口，使用已有只读接口保存调查快照 |
| 告警降噪 | 区分原始重复、跨快照重叠和短时重复行为。保留每条可复核的来源 |
| 事件聚合 | 结合资产、采集节点、通信角色和对象，按时间窗口聚合。支持人工合并、拆分、限时静默和操作记录 |
| AI 自动研判 | 本地近邻分类器结合证据规则给出优先级和置信度。外部模型仅在预览、确认后接收脱敏摘要 |

首次使用点 **体验合成事件**。空白工作区的示例将 24 条输入记录整理为 21 条独立告警、9 组信号和 7 个事件。这个例子展示队列压缩过程，不能用于推算实际准确率、误报率或节省工时。

本地分类器使用合成特征样例，置信度不代表失陷概率。闭环判断仍需人工复核。原平台、租户、账号和配额边界保持不变。

[降噪与聚合口径](docs/incidents.md#降噪与聚合口径) · [模型数据范围](docs/incidents.md#自动初判和外部模型) · [升级步骤](docs/incidents.md#升级)

## SaaS 运营中心

平台管理员可以查看各租户的订阅期限、资源余量和使用趋势。点击“仅有演练”或“暂无新增档案”，可以找到需要协助接入的团队。租户管理员在 **设置 → 企业管理 → 套餐与用量** 查看本组织的额度。

![运营中心，使用合成租户、模拟用量和示例价格](docs/saas-v1.3.png)

| 运营任务 | 可用能力 |
| --- | --- |
| 套餐管理 | 参考模板、月标价、版本发布、上下架，已分配版本保留原额度 |
| 租户订阅 | 试用、转正、续期、套餐变更、到期停用和恢复访问 |
| 用量统计 | 区分真实来源和演练档案，按月核对剧本、模型、Token、MCP 和值守记录，支持 CSV 导出 |
| 客户跟进 | 查看 7 天内到期、达到 80% 月额度的租户，核对服务变更记录 |

适用于 **PostgreSQL Team 单实例、Compose 集群和 Kubernetes**。升级保留原有手动配额。标价用于内部运营参考，本版不执行扣款、开票或自动结算。截图价格均为示例。

[套餐和服务期限](docs/saas.md) · [计量口径](docs/saas.md#统计口径) · [升级与回退](docs/saas.md#升级与回退)

## Kubernetes 部署与运行监控

从 **Team ZIP** 获取 Helm Chart、Prometheus 告警和 Grafana 看板。Web 与 Worker 可以分别升级和扩缩容。已使用 Compose 集群的团队可直接选用监控叠加文件。

![平台管理员在运行监控页查看队列积压、调度趋势、Prometheus 采集和副本冗余](docs/monitoring-v1.2.png)

| 任务 | 入口 |
| --- | --- |
| 安装与升级 | [Helm 部署指南](docs/kubernetes.md) · [滚动升级与回退](docs/kubernetes.md#3-扩缩容与升级) |
| 查看当前运行情况 | 平台管理员登录 → **集群管理 → 运行监控**，检查最近一小时的调度趋势、过期租约与待核实请求 |
| 接入运维平台 | [Prometheus 与 Grafana](docs/kubernetes.md#4-监控与告警)，包含 8 条告警规则与 8 个面板 |
| 保留 Compose 集群 | [启用 Compose 监控](docs/kubernetes.md#compose-监控) |

Kubernetes 模式需准备组织可访问的应用镜像、PostgreSQL、站点证书和独立密钥。应用镜像可由 Team 包内的 Dockerfile 构建。数据库高可用和入口冗余由部署方配置。

## 集群管理与故障接管

Team 现在可运行 **双 Web、双 Worker**。成员在一个节点登录，后续请求可由另一个健康节点处理。执行节点中断时，其他 Worker 可在租约过期后接管未完成的调查。平台管理员可在 **集群管理** 查看节点、任务、故障与资源配额。

![集群管理中心，两个 Web 节点和两个执行节点共享 PostgreSQL，展示运行状态与任务接管](docs/cluster-v1.1.2.png)

- **共享会话**　浏览器登录、OIDC 回调、一次性 AI 预览授权和撤权状态跨节点生效。
- **分布式调度**　调查、剧本、值守、订阅、通知和模型评测使用 PostgreSQL 队列与执行租约。人工审批等待期间释放执行资源。外部回执不明时由管理员核实。
- **节点运维**　支持维护排空、Worker 并发调整、任务优先级、异常处置和接管记录。

[全新部署与 v1.1.1 升级](docs/cluster.md) · [节点维护与扩容](docs/cluster.md#节点维护与扩容) · [故障演练](docs/cluster.md#测试环境演练)

## 选择部署方式

集团安全团队可以在一套 Team 服务中管理多个子公司。顶栏显示当前租户，同一成员可以在不同租户承担不同职责。独立的管理中心可创建租户、移交管理员、调整资源配额、停用与恢复访问。

| 选择 | 数据存储 | 适用范围 |
| --- | --- | --- |
| Local 安装包或源码版 | SQLite | 个人免登录，支持离线演练 |
| [标准 Team](docs/deployment.md) | SQLite | 现有单组织部署保持原启动方式 |
| [企业 Team](docs/tenants.md) | PostgreSQL 17 | 单实例，支持多租户和配额 |
| [Compose 集群](docs/cluster.md) | PostgreSQL 17 | 使用 `compose.cluster.yaml` 启动双 Web 和双 Worker，可叠加监控 |
| [Kubernetes 集群](docs/kubernetes.md) | 外置 PostgreSQL 17 | 使用 `deploy/helm/tracelens` 部署与滚动升级，可选 HPA、PDB 和网络策略 |

![租户管理中心。平台管理员查看租户状态、成员数、存储和并行调查配额，管理界面不展示业务证据](docs/tenants-v1.1.1.png)

- **业务隔离**　调查、记忆检索、数据源和模型配置按租户及个人工作区隔离。剧本审批、通知和协作按租户和平台分区。MCP 客户端使用各自租户的接入地址与令牌。
- **升级**　已有 SQLite 部署可保留原方式。切换到 PostgreSQL 前先停服备份，按[迁移步骤](docs/tenants.md#停服迁移)预检、导入默认租户并核对内容摘要。没有双写或在线迁移。
- **运行范围**　Compose 集群模板提供应用进程级容错，默认共用一台主机、一个入口网关和一个数据库实例。生产环境请另行设计冗余入口、跨主机部署和数据库故障切换。

## 企业登录与权限管理

在 Team 私有部署中，管理员可以接入企业身份源、按组分配调查和审批职责，成员可查看并结束自己的登录会话。现有团队可先沿用本地账号，分批迁移到企业单点登录。桌面版与 Local 版保持免登录。

| 任务 | 操作 |
| --- | --- |
| 接入企业账号 | 在部署端配置 OIDC，在 **设置 → 企业管理 → 身份源** 检查连接，使用测试账号确认组映射和 MFA 声明 |
| 调整职责 | 在 **组织与成员** 分组并分配协作职责，在 **角色权限** 单独控制调查、自动化、连接配置、模型、导出和 MCP |
| 处理离职或误授权 | 停用成员或结束全部会话，检查旧 MCP 令牌是否失效，在 **安全审计** 核对操作记录 |

[Keycloak 与 Entra ID 配置、账号绑定和升级步骤](docs/identity.md) · [部署与恢复](docs/deployment.md)

![Team 企业管理。管理员按组织分组查看成员、身份来源、职责和功能权限](docs/identity-v1.1.png)

## 第一次调查

**DNS 拦截发生后，能否认定终端没有外连？**

1. 在首次启动页选择 **体验离线调查**。已有工作区可点 **工作台 → 新建演练**。无需真实 TDP 凭据或模型密钥。
2. 打开“核实三条记录的设备归属”，依次点开 `D001`、`H001` 和 `D002`。合成记录显示终端在 DNS 查询被拦截前 36 秒已经外连。此次拦截无法排除先前的连接，单凭外连也无法确认终端失陷。
3. 点 **提交核查**，选中引用，写下判断和待补查事项。在后续任务中选择 **同意** 或 **退回补证**。完成后打开 **执行记录与报告 → 导出报告**，保留引用和办理历史。

Local 可由本人完成上述演练。Team 可在 **协作 → 发起协作演练** 中分配核查与审批角色。演练平台、真实平台的记录分别保存。切换到演练会暂停真实平台的自动任务，结束后请退出演练。[完整案例与反证](docs/demo-case.md)

## 日常工作

| 入口 | 能完成的工作 |
| --- | --- |
| **工作台** | 查看当前角色的待办、临期任务和最近调查。在同一屏核对依据、提交意见或复核 |
| **事件** | 归并重复告警、复核优先级、追溯原始证据、人工纠正与静默 |
| **调查** | 从 IP、域名、告警主机或已存快照开始单次、自主、协同或剧本调查。保存筛选视图，预览报告 |
| **情报** | [关联 DNS 与终端](docs/fusion.md)，[核对情报冲突](docs/intelligence.md)，查看[图谱与交换](docs/exchange.md)、[历史知识](docs/memory.md) |
| **自动化** | [编排剧本](docs/playbooks.md)、安装模板、[配置持续值守](docs/watch.md)，按新增或变化触发复查 |
| **协作** | [分配任务、独立复核、多人会签](docs/desk.md)，退回后重新计票，等待期间保留执行进度 |
| **分析** | [回放和评测](docs/evaluation.md)，[检查耗时热力图、比较版本、导出运营报表](docs/operations.md) |

在顶栏使用 **⌘ K / Ctrl K** 查找功能、档案和任务。设置入口集中管理数据源、Agent、模型和 MCP。主题按钮可切换深色与浅色。[工作台操作指南](docs/product.md)

![调查详情。当前证据快照、调查判断、覆盖缺口和后续核查建议](docs/investigation-v1.png)

## 接入环境与数据边界

- **TDP**　通过 **设置 → 连接设置** 配置已授权的 HTTPS 地址和独立请求方凭据。兼容目标为 ThreatBook TDP 3.3.13 的安全态势、告警主机和日志只读接口。单次查询最长 31 天，每个快照最多保留 500 条有效记录。注意查询权限和覆盖提示。[接口范围](docs/local.md#结果覆盖与兼容性)
- **DNS、终端和情报**　OneDNS、OneSEC 和通用 EDR 支持导出文件或组织自建的授权 HTTPS 网关。外部情报接收方和指标需单独核对。[数据源手册](docs/fusion.md)
- **模型与 MCP**　模型可选，未配置时仍可按本地规则调查。使用模型前检查接收方和数据预览。MCP 默认关闭，90 个工具中 83 个只读。外部客户端可将结果转交模型，请按最小范围授权。[Agent 与模型](docs/management.md) · [MCP 接入](docs/mcp.md)
- **私有部署**　Team 按账号与平台隔离档案，协作只共享经授权的任务数据。部署主机管理员可以接触存储文件。密钥和备份未做应用层加密，需限制目录和备份访问。平台管理员使用独立账号，数据库和主机管理员仍属于受信运维人员。
- **调查边界**　不自动封禁地址、隔离设备或改写 TDP 策略。人工状态变更只更新工作区。模型建议和质量评分需结合证据人工复核。[架构与权限边界](docs/architecture.md)

## 开发与反馈

[开发与测试](docs/development.md) · [安装包构建](https://github.com/GuoyuanSen/tracelens/actions/workflows/desktop.yml) · [提交问题](https://github.com/GuoyuanSen/tracelens/issues)。请附版本、系统和脱敏复现步骤，不要上传密钥、原始业务日志或工作区备份。

TraceLens 是独立的非官方项目，未获得 ThreatBook 官方背书。ThreatBook 与 TDP 名称用于说明兼容目标。图谱使用本地打包的 [Cytoscape.js](docs/cytoscape-LICENSE.txt)。早期讨论受到 [NAXG/ThreatMCP](https://github.com/NAXG/ThreatMCP) 的启发。
