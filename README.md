![TraceLens 威胁透镜 2.1 · AI 安全调查与运营平台](docs/brand/banner-v2.svg)

# TraceLens · 威胁透镜

**修复后是否复发？谁同意暂时接受风险？什么时候必须再检查？**

TraceLens 把已有漏洞报告、资产台账、威胁情报和安全事件放在同一工作区。分析员可以核对影响范围和优先级，发起整改工单，跟踪回执和复测结果。关闭后出现新的受影响报告时，团队可以对照历史证据核实复发。暂时无法整改的风险可指定责任人和期限，提交例外审批。支持本地离线演练与内网团队部署，保留告警降噪、多 Agent 调查、处置验证和审批回放。

[下载 v2.1.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.1.2) · [复发与例外](#复发检测与例外审批) · [整改工单](#整改工单与修复验证) · [漏洞管理](#漏洞管理与修复建议) · [桌面导航](#桌面导航) · [第一次调查](#第一次调查) · [团队部署](#选择部署方式) · [升级与迁移](#升级与迁移) · [使用手册](docs/README.md) · [版本记录](CHANGELOG.md)

## 下载安装

个人体验选桌面安装包，已内置 Python。打开 TraceLens 后会在浏览器启动本机工作台，使用期间请保留应用窗口。首次演练无需真实 TDP 账号或模型密钥。

| 下载 | 适用场景 | 启动方式 |
| --- | --- | --- |
| [Windows x64 · EXE](https://github.com/GuoyuanSen/tracelens/releases/download/v2.1.2/TraceLens-Windows-x64-v2.1.2-Setup.exe) | Windows 电脑 | 运行安装向导，从开始菜单打开 TraceLens |
| [macOS · Apple 芯片](https://github.com/GuoyuanSen/tracelens/releases/download/v2.1.2/TraceLens-macOS-arm64-v2.1.2.dmg) | M 系列 Mac | 打开 DMG，将应用拖进“应用程序” |
| [macOS · Intel](https://github.com/GuoyuanSen/tracelens/releases/download/v2.1.2/TraceLens-macOS-x64-v2.1.2.dmg) | Intel Mac | 打开 DMG，将应用拖进“应用程序” |
| [Local 源码版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v2.1.2/TraceLens-Local-v2.1.2.zip) | Windows、macOS、Linux，需 Python 3.9+ | 解压后运行 `start.bat`、`start.command` 或 `python3 run.py` |
| [Team 私有部署版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v2.1.2/TraceLens-Team-v2.1.2.zip) | 内网团队或多租户环境 | 按[部署手册](docs/deployment.md)配置账号、HTTPS 和存储 |

Windows 安装包未使用发行证书签名。macOS 使用临时签名，未经 Apple 公证。请按组织策略选择安装方式，并在[发布页](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.1.2)核对 SHA-256。[本机启动与端口设置](docs/local.md)

## 复发检测与例外审批

**查看修复后再次出现的风险**　在合成演练中进入 **资产与风险 → 复发检测**，点击 **载入演练样例**。打开疑似复发记录，对照已关闭工单和新报告，确认后原漏洞回到待修复，可另开工单。排除复发会保留复核意见。

![复发台账中对照关闭和观测时间，以及按有可靠观测的工单计算的复发率](docs/recurrences-212.png)

**处理暂时无法整改的风险**　在漏洞详情点击 **申请例外**，选择有期风险接受、暂缓整改或误报。已有未结工单时可以 **申请延期**。填写业务责任人、理由、措施或反证、复核时间和到期时间。审批人从协作任务核对脱敏摘要，申请人可查看本地风险建议。

![例外详情中的复核材料、补偿措施与风险建议](docs/exception-review-212.png)

Local 须由本人明确审批。Team 需要独立审批，P1 至少两人会签。例外需要续期时重新审批。遇到到期、撤销或依据变化，请回到台账查看状态和后续待办。批准例外不会把漏洞计为已修复。

[演练步骤、复发率分母和审批规则](docs/governance.md) · [导入已有报告](docs/vulnerabilities.md)

## 整改工单与修复验证

从 **资产与风险 → 漏洞管理中心** 开始。在空白工作区进入合成演练并载入数据，打开财务报表服务上的报表组件记录，点 **发起整改**。从 **整改工单** 可查看本人发起的工单，受派人从 **团队协作 → 我的待办** 办理。

![整改工单中心，查看未结、待验收、临期、超时和按时关闭率](docs/repairs-211.png)

| 阶段 | 操作和判断依据 |
| --- | --- |
| 发起与分派 | 核对受影响的资产和组件，选择办理人，填写脱敏目标与时限。改派和重办沿用原截止时间 |
| 办理回执 | 办理人登记实际完成时间和变更回执。任务提交后仍需复测 |
| 修复验证 Agent | 在本地比对复测报告中的资产、编号、组件、版本、时间和结论。资料不足时提示补证，复测未通过可退回重办 |
| 人工复核 | 发起人核对验证结果并填写复核意见。关闭时同步对应的漏洞记录，其他资产上的同编号记录独立跟进 |

**SLA** 按连续自然时间计算，P1 至 P4 的初始时限依次为 1、3、7、30 天，可在建单时调整。临期和逾期分别发站内提醒。按时关闭率以人工复核关闭的工单为分母，撤销不计入。

<details>
<summary>查看第二轮复测、证据核对和人工复核</summary>

![合成工单中的逐项复测结果、退回重办与两轮处理记录](docs/repair-proof-211.png)

</details>

修复验证只核对提交的证据，不主动扫描设备或执行补丁。报告真伪和实际变更结果仍需人工确认。[演练步骤、证据格式与时限口径](docs/repairs.md)

## 漏洞管理与修复建议

进入 **资产与风险 → 漏洞管理中心**，导入已有的 CSV、JSON 或带明确漏洞声明的 CycloneDX 文件。也可在空白工作区进入合成演练，载入六条记录。想看关联事件时，先从工作台选择 **体验 2.0 合成事件**。

![漏洞管理中心，显示合成报告中的五个编号、六条记录和资产关联](docs/vulns-210.png)

| 操作 | 可以核对什么 |
| --- | --- |
| 漏洞管理中心 | 按漏洞或资产查看，按负责人、严重度、优先级筛选。漏洞编号去重，保留各台资产的影响记录 |
| AI 漏洞研判 | 查看四个角色的判断和引用。综合报告、业务重要性、暴露情况、KEV、EPSS 和同资产事件，列出待补证据 |
| 修复建议中心 | 对照报告的修复版本与依据，查看变更准备、缓解措施、回退条件和验证步骤，导出脱敏 Markdown |

**默认使用本地规则。** 外部模型只在预览并单次授权后补充复核重点。公开情报联网同步默认关闭。TraceLens 仅处理已有报告，不主动扫描资产或自动安装补丁。登记“已修复”仍需人工复测。

[完整指南与指标口径](docs/vulnerabilities.md) · [漏洞报告样例](docs/vuln-report.csv) · [资产台账样例](docs/vuln-assets.csv) · [CycloneDX 样例](docs/vuln-bom.json)

<details>
<summary>查看四角色研判与修复建议</summary>

![合成漏洞记录的四角色研判与证据缺口](docs/vuln-review-210.png)

![核对修复版本、准备工作、影响和回退建议](docs/vuln-plan-210.png)

</details>

## 桌面导航

常用入口位于左侧。展开分组查找功能，收藏每天使用的页面，或从最近访问返回。需要看宽表和剧本画布时可以收起侧栏。按 **⌘ K / Ctrl K** 搜索页面、档案和任务。

| 你正在做什么 | 下一步 |
| --- | --- |
| 在事件队列中核查主机 | 从事件详情打开资产画像，沿时间线查看记录与来源。关闭抽屉回到原事件 |
| 需要补充调查依据 | 在当前事件打开调查助手，直接提问或查看反证。切换目标时先核对事件与资产 |
| 想从一个 IP 开始查看关系 | 打开关系图谱，填写调查目标与时间范围 |
| 刚完成回执或审批 | 从原任务进入协作办理后，返回对应的处置或策略继续核对 |

[桌面工作台使用指南](docs/product.md) · [事件中心](docs/incidents.md) · [查询与证据范围](docs/copilot.md)

![桌面工作台的左侧导航、常用收藏和智能事件队列](docs/desktop-201.png)

## 第一次调查

在空白工作区的首页点击 **体验 2.0 合成事件**，或从 **事件中心 → 智能事件中心** 进入演练。系统会保存四份合成档案，演练期间暂停当前工作区真实平台的自动复查。使用 Team 时会计入档案额度。完成后点 **退出演练**。

### 1. 判断哪台主机需要优先核查

在[智能事件中心](docs/incidents.md)选择“主动外连远控类地址”。点证据编号核对原文，再从事件详情打开 **资产画像**，查看财务终端 `192.0.2.10` 的活动。先检查设备身份、连接结果和时间顺序，再判断这些活动是否有关联。风险分用于排序，时间接近只能提示关联。

![合成财务终端的资产画像，展示风险分构成、处置历史及可回溯的行为时间线](docs/asset-v2.png)

想练习查找反证，可以在[调查助手](docs/copilot.md)中问“192.0.2.10 有哪些外连？”，再追问“有反证吗？”。点开引用核查回答。另一个[离线调查案例](docs/demo-case.md)展示了 DNS 拦截前 36 秒已经发生的外连。

### 2. 让 Agent 在审批范围内调查

进入 **自动化 → 自主安全运营 → 新建策略**，选择“未结高优先级事件”和“异常外连调查”，将总调查次数设为 1。匹配后打开审批快照，核对输入和调查范围。进入协作中心批准，返回策略页点 **立即检查**，再从 **回放** 核对执行步骤与证据。

**策略默认关闭。** 本版可从五个固定的只读剧本中选择。每次只审批一份快照，审批一小时有效。执行前再次核对输入和权限，只使用已有本地证据，网络查询和外部模型预算均为零。策略支持暂停，输入变化、审批失效或执行失败会触发保护。[审批和执行规则](docs/autonomy.md)

<details>
<summary>查看自主运营策略与审批入口</summary>

![单次调查审批完成后，定位到原策略并提示下一步检查](docs/policy-v2.png)

</details>

### 3. 核实处置后是否仍有同类活动

从事件详情进入 **处置验证**，按资产分派，填写处置目标、责任人和期限。办理人在协作中心记录真实完成时间和回执，发起人再复查。演练时可按[处置验证指南](docs/remedy.md)模拟复发。

| 复查发现 | 如何处理 |
| --- | --- |
| 完成处置后仍有同类活动 | 核查原始记录和处置范围，决定是否重开 |
| 采集缺失、身份不一致或观察不足 | 先补证，不能凭空结果认定处置成功 |
| 暂未再现且覆盖满足要求 | 人工复核后关闭该资产任务，按需继续观察 |
| 验证窗口结束后又出现匹配证据 | 回看上一轮回执和新增记录，判断是否复发 |

### 4. 复盘团队运营效果

在 **运营分析 → 价值驾驶舱** 按时间、优先级和资产筛选。点指标卡查看贡献明细，回到原事件或处置任务。导出脱敏管理报告前，先核对样本量、观察窗口和[指标定义](docs/value.md)。

<details>
<summary>查看合成演练中的运营指标和事件明细</summary>

![价值驾驶舱合成样例，指标可下钻到事件和处置记录](docs/value-v2.png)

图中演练只包含一次已验证后模拟复发的处置。样本中的百分比不能代表真实环境的准确率或运营成效。

</details>

## 按任务查找功能

| 任务 | 指南 |
| --- | --- |
| 接班、分派和复核 | [工作台与调查档案](docs/product.md) · [任务分派、独立审批和会签](docs/desk.md) |
| 排查资产与关联行为 | [事件降噪](docs/incidents.md) · [攻击链与资产画像](docs/chain.md) · [历史案例](docs/memory.md) |
| 补充证据与威胁情报 | [DNS 与终端](docs/fusion.md) · [多源情报](docs/intelligence.md) · [关系图谱与交换](docs/exchange.md) |
| 组织多 Agent 调查 | [协同调查](docs/collaboration.md) · [角色与模型](docs/management.md) · [评估与回放](docs/evaluation.md) |
| 编排与值守 | [可视化剧本](docs/playbooks.md) · [模板与流程统计](docs/operations.md) · [持续值守](docs/watch.md) |
| 运营多个客户 | [客户授权与切换](docs/mssp.md) · [租户管理](docs/tenants.md) · [套餐与用量](docs/saas.md) |

使用 **⌘ K / Ctrl K** 搜索功能、档案和任务。设置入口提供数据源、模型和 [MCP Server](docs/mcp.md) 管理。

## 选择部署方式

| 部署方式 | 存储 | 适合谁 |
| --- | --- | --- |
| [Local](docs/local.md) | SQLite | 个人分析、离线演练、本地证据整理 |
| [标准 Team](docs/deployment.md) | SQLite | 单组织内网协作、统一接入和审批 |
| [多租户 Team](docs/tenants.md) | PostgreSQL 17 | 按租户划分工作区和配额，按客户授权查看汇总 |
| [Compose 集群](docs/cluster.md) | PostgreSQL 17 | 双 Web、双 Worker、共享会话与分布式调度 |
| [Kubernetes](docs/kubernetes.md) | 外置 PostgreSQL 17 | Helm 部署、滚动升级、扩缩容和[运行监控](docs/kubernetes.md#4-监控与告警) |

Team 可接入 [OIDC 单点登录和角色管理](docs/identity.md)。客户汇总仅展示被授权账号在各客户的个人工作区数据，进入客户后按该租户权限查看明细。Compose 示例共用宿主机、入口和数据库，跨主机冗余及数据库故障切换需要单独部署。

## 升级与迁移

升级到 v2.1.2 前请先停写并备份。保留原数据目录和 MCP 配置。SQLite 启动时自动创建复发与例外表。PostgreSQL 请先执行 v2.1.2 初始化任务，再更新所有同版 Web 和 Worker。旧的接受风险和误报记录保留原状，不会补造审批。复发检测从新版确认导入的报告开始。

1. 先停写，退出旧版服务和 MCP 客户端，按[备份与回退指南](docs/backup.md)保留完整数据目录和配置。
2. Local 和标准 Team 在启动后自动建表。PostgreSQL 先运行新版初始化任务，再部署同一版本的 Web 和 Worker。[从旧版升级](docs/deployment.md) · [从 SQLite 停服迁移](docs/tenants.md#停服迁移)
3. 用独立演练工作区检查事件、审批、回放和处置验证，再恢复原有调度。跨客户运营需要逐户配置授权。

仓库已由 `tracelens-tdp` 更名为 `tracelens`。原数据目录、桌面应用标识和 MCP 配置保持不变。通过 Git 克隆的用户可在原项目目录更新远端地址。

```bash
git remote set-url origin https://github.com/GuoyuanSen/tracelens.git
```

## 接入环境与数据边界

- **TDP**　通过 **系统管理 → 连接设置** 配置已授权的 HTTPS 地址和独立请求方凭据。兼容目标为 ThreatBook TDP 3.3.13 的安全态势、告警主机和日志只读接口。单次查询最长 31 天，每个快照最多保留 500 条有效记录。注意查询权限和覆盖提示。[接口范围](docs/local.md#结果覆盖与兼容性)
- **DNS、终端和情报**　OneDNS、OneSEC 和通用 EDR 支持导出文件或组织自建的授权 HTTPS 网关。外部情报接收方和指标需单独核对。[数据源手册](docs/fusion.md)
- **模型与 MCP**　模型可选，未配置时仍可按本地规则调查。使用模型前检查接收方和数据预览。MCP 默认关闭，90 个工具中 83 个只读。外部客户端可将结果转交模型，请按最小范围授权。[Agent 与模型](docs/management.md) · [MCP 接入](docs/mcp.md)
- **私有部署**　Team 按账号与平台隔离档案，协作只共享经授权的任务数据。部署主机管理员可以接触存储文件。密钥和备份未做应用层加密，需限制目录和备份访问。平台管理员使用独立账号，数据库和主机管理员仍属于受信运维人员。
- **调查边界**　不自动封禁地址、隔离设备或改写 TDP 策略。人工状态变更只更新工作区。模型建议和质量评分需结合证据人工复核。[架构与权限边界](docs/architecture.md)

## 开发与反馈

[开发与测试](docs/development.md) · [安装包构建](https://github.com/GuoyuanSen/tracelens/actions/workflows/desktop.yml) · [提交问题](https://github.com/GuoyuanSen/tracelens/issues)。请附版本、系统和脱敏复现步骤，不要上传密钥、原始业务日志或工作区备份。

TraceLens 是独立的非官方项目，未获得 ThreatBook 官方背书。ThreatBook 与 TDP 名称用于说明兼容目标。图谱使用本地打包的 [Cytoscape.js](docs/cytoscape-LICENSE.txt)。早期讨论受到 [NAXG/ThreatMCP](https://github.com/NAXG/ThreatMCP) 的启发。
