![TraceLens 3.9 · 威胁透镜｜AI 驱动的企业安全运营与风险治理平台](docs/brand/banner-v3.svg)

# TraceLens 3.9 · 威胁透镜

**AI 驱动的企业安全运营与风险治理平台**

接班后，先看分配给自己的工作和最快到期的事项。打开一张工单，可以核对回执、确认缺少的证据，把补证任务交给有权限的同事。调查、审批、整改和复发记录保留各自的依据与时间线。

[下载 v3.9.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.9.0) · [工作台与待办](#角色化工作台与统一待办) · [第一次演练](#第一次演练) · [使用手册](docs/README.md) · [团队部署](docs/deployment.md) · [升级指南](docs/upgrade-v3.md) · [版本记录](CHANGELOG.md) · [后续规划](docs/roadmap.md)

> **本版更新 · [交付加固、压测与备份恢复](docs/reliability.md)**　用临时数据库验证并发请求、重启后写入、升级和回退。备份恢复前检查文件边界和数据库完整性。

## 下载安装

第一次体验建议选桌面安装包。已内置 Python，打开应用后使用浏览器访问本机工作台。演练不需要真实平台账号或模型密钥。

| 下载 | 适用环境 | 开始使用 |
| --- | --- | --- |
| [Windows x64 · EXE](https://github.com/GuoyuanSen/tracelens/releases/download/v3.9.0/TraceLens-Windows-x64-v3.9.0-Setup.exe) | 64 位 Windows | 运行安装向导，从开始菜单打开 TraceLens |
| [macOS · Apple 芯片](https://github.com/GuoyuanSen/tracelens/releases/download/v3.9.0/TraceLens-macOS-arm64-v3.9.0.dmg) | M 系列 Mac | 打开 DMG，将应用拖到“应用程序” |
| [macOS · Intel](https://github.com/GuoyuanSen/tracelens/releases/download/v3.9.0/TraceLens-macOS-x64-v3.9.0.dmg) | Intel Mac | 打开 DMG，将应用拖到“应用程序” |
| [Local 源码版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v3.9.0/TraceLens-Local-v3.9.0.zip) | Windows、macOS、Linux，Python 3.9+ | 解压后双击 `start.bat`、`start.command`，或运行 `python3 run.py` |
| [Team 私有部署版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v3.9.0/TraceLens-Team-v3.9.0.zip) | 团队协作、内网或多租户环境 | 按[部署指南](docs/deployment.md)配置身份、HTTPS 和存储 |

Windows 安装包未使用发行证书签名。macOS 使用临时签名，未经 Apple 公证。请按组织策略安装，在[正式发布页](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.9.0)核对 SHA-256。[如何选择版本](docs/edition-guide.md) · [本机端口与启动](docs/local.md)

## 角色化工作台与统一待办

从左侧常驻入口选择工作方式。

| 入口 | 适合做什么 |
| --- | --- |
| **工作台** | 按当前视角优先展示三项工作、分类计数和常用操作。可在授权范围内切换调查、办理、审批等视角 |
| **运营概览** | 按调查、治理和运营查看指标与数据缺口，点“跟进逾期工单”直接打开超期列表 |
| **统一待办** | 一次查看本人能办理或跟进的任务，按优先级、来源与期限筛选，选中记录后核对证据并继续办理 |

![办理视角下的优先事项、到期提醒与协作任务](docs/workbench-310.png)

**处理一张逾期工单**　从工作台点“已逾期”，选中工单，在右侧核对阻断原因。需要补充证据时，点“请求补证”，选接收人和期限并确认。办理人提交报告编号后，发起人核收并回到原工单独立核对复测结果。补证不改变原截止时间。

![已筛选的两张逾期工单和选中项的办理入口](docs/inbox-310.png)

**查找一条记录**　按 **⌘ K** 或 **Ctrl K**，输入功能名称、编号、IP、域名或标签。精确编号优先，也可以用空格组合条件。演练中试试 `CVE-2099-0001 财务`。结果仅来自当前账号、租户和来源已有的授权记录。

<details>
<summary>查看搜索结果和补证操作</summary>

![全局搜索关联的漏洞与工单](docs/search-310.png)

![提交补证前核对业务编号、原因、期限与接收人](docs/handoff-310.png)

</details>

[角色与偏好](docs/workbench.md) · [待办和返回](docs/inbox-usage.md) · [补证交接](docs/handoffs.md) · [全局搜索](docs/global-search.md) · [运营概览](docs/hub.md)

### 第一次演练

1. 在工作台选择合成演练，打开 **漏洞管理中心** 并载入演练数据。进入 **资产治理**，查看财务报表服务上的多条报告如何关联到同一资产。可以从顶部搜索框按演练编号找回原报告。
2. 从 **AI 修复中心** 选中报告，点击 **生成修复方案**，展开预检结果，核对目标版本、依赖和回退条件。材料不足的条目会保留具体原因。
3. 提交模拟审批。Local 由本人在协作任务中明确复核。试点通过后，在下一批选择“回执超时”，观察计划如何暂停，再试一次原批次补证。
4. 返回 **运营概览** 或 **工作台** 查看当前记录。模拟通过不会关闭漏洞。需要办理真实整改时，另行创建工单，核对变更回执和独立复测证据。

[查看演练步骤](docs/rollouts.md) · [了解运营概览](docs/hub.md) · [学习事件调查](docs/demo-case.md)

## 按工作目标选择入口

| 工作目标 | 推荐路径 | 可以核对什么 |
| --- | --- | --- |
| 值守与降噪 | [事件中心](docs/incidents.md) → [跨平台关联](docs/correlations.md) → [资产画像](docs/chain.md) | 关联依据、冲突、时间顺序和原始引用 |
| 多 Agent 调查 | [调查助手](docs/copilot.md) → [Agent 编排](docs/orchestration.md) → [质量评估](docs/evaluation.md) | 哪个角色作出判断，引用了什么，缺少什么 |
| 资产与权限复核 | [资产治理](docs/assets.md) · [身份权限](docs/access.md) · [云与容器](docs/cloud.md) | 责任人、优先级、数据缺口、复核期限与历史 |
| 漏洞整改 | [报告研判](docs/vulnerabilities.md) → [工单](docs/repairs.md) → [集成中心](docs/integrations.md) → [变更观察](docs/changes.md) | 哪一批有新回执，哪一批需要停下，谁已核对回退 |
| 风险例外与复发 | [风险审批](docs/governance.md) · [处置验证](docs/remedy.md) | 授权范围、到期时间、复测和复发依据 |
| 复用调查经验 | [历史案例](docs/memory.md) · [运营知识库](docs/runbooks.md) · [调查剧本](docs/playbooks.md) | 哪个版本已复核，适用条件和依据是否仍有效 |
| 团队运营 | [协作中心](docs/desk.md) · [运营报告](docs/value.md) · [多客户视图](docs/mssp.md) | 任务积压、审批进度、指标口径和客户授权范围 |

<details>
<summary>查看工作台与演练截图</summary>

![运营概览中的工作区指标与数据缺口](docs/hub-v3.png)

![合成演练中的风险例外复核材料](docs/exception-review-212.png)

![分批模拟的试点与预检结果](docs/fix-plan-220.png)

![企业工单与流水线的只读状态](docs/integrations.png)

早期版本截图用于说明操作流程，导航以 3.1 工作台为准。

</details>

## 部署与升级

个人工作区默认在本机使用 SQLite。团队可选择单组织内网部署，或使用 PostgreSQL 17 管理多租户、共享会话与分布式调度。多客户视图只汇总获授权的工作区。单机 Compose 示例共用宿主机，跨主机容灾需要独立规划。

[部署选型](docs/edition-guide.md) · [OIDC 与权限](docs/identity.md) · [租户隔离](docs/tenants.md) · [集群部署](docs/cluster.md) · [Kubernetes](docs/kubernetes.md) · [运行诊断](docs/readiness.md)

**从旧版升级** 时，先停写并[备份](docs/backup.md)，保留现有数据目录和 MCP 配置。SQLite 启动时自动初始化。PostgreSQL 先执行 3.9.0 初始化任务，再更新同版 Web 和 Worker。恢复调度前先在隔离工作区验证读写和授权。[升级与回退清单](docs/upgrade-v3.md)

## 数据和操作边界

- **接入已有证据**　支持授权的 ThreatBook TDP 只读接口、DNS 和终端导出、已有漏洞报告、云资源清单与外部变更记录。Jira、ServiceNow、GitLab CI 和 Jenkins 适配器按指定编号读取结果。通用 Webhook 与补丁回执通过工作区导入。[数据接入](docs/fusion.md) · [企业平台配置](docs/integration-config.md)
- **模型与复核**　没有外部模型时，仍可使用本地规则、演练和证据复核。外部模型是可选能力，使用前核对接收方、数据预览和授权。MCP 默认关闭，启用后请限制工具和工作区范围。[模型管理](docs/management.md) · [MCP 接入](docs/mcp.md)
- **变更责任**　TraceLens 不主动扫描设备、安装补丁、触发生产流水线或执行回退。人工审批、风险接受、模拟通过和平台报告成功各有不同含义。实际关闭需要独立的复测与人工判断。
- **私有数据**　部署主机和数据库管理员属于受信运维人员。密钥和备份没有应用层加密，请限制目录访问并妥善保管备份。[架构与权限边界](docs/architecture.md)

## 开发与反馈

[开发与测试](docs/development.md) · [桌面验收](docs/desktop-acceptance.md) · [安装包构建](https://github.com/GuoyuanSen/tracelens/actions/workflows/desktop.yml) · [提交问题](https://github.com/GuoyuanSen/tracelens/issues)

反馈时请提供操作系统、版本和脱敏复现步骤。请勿上传密钥、原始业务日志、客户信息或工作区数据库。

TraceLens 是独立开发的非官方项目，与微步在线及其他接入平台无官方隶属关系。产品名称和商标归各自权利人所有。
