![TraceLens 5.0 · 威胁透镜｜AI 驱动的企业安全运营与风险治理平台](docs/brand/banner-v5.svg)

# TraceLens 5.0 · 威胁透镜

**AI 驱动的企业安全运营与风险治理平台**

一张工单收到了完成回执，风险真的消除了吗？TraceLens 把原报告、办理责任、本轮回执、独立复测和后续观测放在同一条核对路径中。出现冲突时，可以回到原始依据，找到需要补证或重新整改的人。

[最新正式版](https://github.com/GuoyuanSen/tracelens/releases/latest) · [v5.0.0 发布说明](https://github.com/GuoyuanSen/tracelens/releases/tag/v5.0.0) · [使用手册](docs/README.md) · [升级指南](docs/upgrade-v3.md) · [版本记录](CHANGELOG.md)

## 先看一张需要重新整改的工单

打开 **运营分析 → 运营验收**，依次选择 **复测缺证** 和 **确认复发**。两次演练都使用内置合成材料，不需要真实平台或外部模型。第一张缺少独立报告，第二张能核对全部八个环节，却已确认复发。是否重新整改取决于最新的风险证据。

![已确认复发的合成案例与核对依据](docs/acceptance-500.png)

## 下载安装

第一次体验建议选桌面安装包。已内置 Python，打开应用后使用浏览器访问本机工作台。演练不需要真实平台账号或模型密钥。

| 下载 | 适用环境 | 开始使用 |
| --- | --- | --- |
| [Windows x64 · EXE](https://github.com/GuoyuanSen/tracelens/releases/download/v5.0.0/TraceLens-Windows-x64-v5.0.0-Setup.exe) | 64 位 Windows | 运行安装向导，从开始菜单打开 TraceLens |
| [macOS · Apple 芯片](https://github.com/GuoyuanSen/tracelens/releases/download/v5.0.0/TraceLens-macOS-arm64-v5.0.0.dmg) | M 系列 Mac | 打开 DMG，将应用拖到“应用程序” |
| [macOS · Intel](https://github.com/GuoyuanSen/tracelens/releases/download/v5.0.0/TraceLens-macOS-x64-v5.0.0.dmg) | Intel Mac | 打开 DMG，将应用拖到“应用程序” |
| [Local 源码版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v5.0.0/TraceLens-Local-v5.0.0.zip) | Windows、macOS、Linux，Python 3.9+ | 解压后双击 `start.bat`、`start.command`，或运行 `python3 run.py` |
| [Team 私有部署版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v5.0.0/TraceLens-Team-v5.0.0.zip) | 团队协作、内网或多租户环境 | 按[部署指南](docs/deployment.md)配置身份、HTTPS 和存储 |

Windows 安装包未使用发行证书签名。macOS 使用临时签名，未经 Apple 公证。请按组织策略安装，在[正式发布页](https://github.com/GuoyuanSen/tracelens/releases/tag/v5.0.0)核对 SHA-256。[如何选择版本](docs/edition-guide.md) · [本机端口与启动](docs/local.md)

## 按实际职责办理

| 场景 | 推荐路径 | 判断依据 |
| --- | --- | --- |
| 当班分析与交接 | [工作台](docs/shift.md) → [统一待办](docs/inbox-usage.md) → [保存证据关系](docs/relations.md) | 当前选中对象、轮次、期限、责任人与来源版本 |
| 企业整改 | [企业增量接入](docs/feeds.md) → [责任映射](docs/ownership.md) → [工单协同](docs/tickets.md) → [交接与回写](docs/handover.md) | 真实授权、稳定资产标识、关联编号及送达状态 |
| 验收与复发 | [场景验收](docs/policies.md) · [完整调查链](docs/journey.md) · [风险例外](docs/governance.md) | 直接整改按适用条件核对，例外单列，缺少观测不算风险消除 |
| AI 复核 | [调查助手](docs/context_ai.md) → [差异与草稿](docs/brief.md) → [研判评测](docs/grading.md) → [策略准入](docs/assurance.md) | 事实、反证、规则、模型建议、纠正记录与独立审核 |
| 负责人和客户 | [组织治理](docs/portfolio.md) · [治理趋势](docs/outcomes.md) · [试点对照](docs/pilots.md) | 授权范围、分母、缺报、复测覆盖和复发观测 |
| 企业交付 | [交付验收](docs/delivery.md) · [备份恢复](docs/reliability.md) · [签名说明](docs/signing-guide.md) | 逐项核实环境、恢复、凭据保护与发布资质 |

<details>
<summary>查看工作台、AI 复核和试点工具</summary>

![当班重点与统一待办](docs/shift-500.png)

![工单核查及差异说明](docs/assistant-500.png)

![正式试点未录入数据时的四周对照安排](docs/pilot-500.png)

</details>

## 接入和试点之前

- **从只读开始。** 用现有授权导出准备资产、工单和复测增量，先预览候选与冲突。回写仅面向脱敏评论或补证请求，需逐次授权并由组织控制的接收端执行。投递结果未知时按原键核对，避免重复提交。TraceLens 不会据此自动关单。
- **保留独立复核。** 关键审批和策略准入使用不同账号。Local 适合个人核查和合成演练，正式团队的跨账号协作、权限撤销和职责分离要在 Team 中核对。
- **先收集基线。** 使用试点工具记录真实授权范围、原流程和新版耗时、错误放行、证据覆盖与样本量。历史重放、特选反例和合成演练分开统计。本版完成工程验收，未在客户生产环境跑过真实试点，未验证付费意愿。

## 部署与升级

个人工作区默认在本机使用 SQLite。团队可选择单组织内网部署，或使用 PostgreSQL 17 管理多租户、共享会话与分布式调度。多客户视图只汇总获授权的工作区。单机 Compose 示例共用宿主机，跨主机容灾需要独立规划。

[部署选型](docs/edition-guide.md) · [OIDC 与权限](docs/identity.md) · [租户隔离](docs/tenants.md) · [集群部署](docs/cluster.md) · [Kubernetes](docs/kubernetes.md) · [运行诊断](docs/readiness.md)

**从旧版升级** 时，先停写并[备份](docs/backup.md)，保留现有数据目录和 MCP 配置。SQLite 启动时自动初始化。PostgreSQL 先执行 5.0.0 初始化任务，再更新同版 Web 和 Worker。恢复调度前先在隔离工作区验证读写和授权。[升级与回退清单](docs/upgrade-v3.md)

## 数据和操作边界

- **接入已有证据**　支持授权的 ThreatBook TDP 只读接口、DNS 和终端导出、已有漏洞报告、云资源清单与外部变更记录。Jira、ServiceNow、GitLab CI 和 Jenkins 适配器按指定编号读取结果。通用 Webhook 与补丁回执通过工作区导入。[数据接入](docs/fusion.md) · [企业平台配置](docs/integration-config.md)
- **模型与复核**　没有外部模型时，仍可使用本地规则、演练和证据复核。外部模型是可选能力，使用前核对接收方、数据预览和授权。MCP 默认关闭，启用后请限制工具和工作区范围。[模型管理](docs/management.md) · [MCP 接入](docs/mcp.md)
- **变更责任**　TraceLens 不主动扫描设备、安装补丁、触发生产流水线或执行回退。人工审批、风险接受、模拟通过和平台报告成功各有不同含义。实际关闭需要独立的复测与人工判断。
- **私有数据**　部署主机和数据库管理员属于受信运维人员。密钥和备份没有应用层加密，请限制目录访问并妥善保管备份。[架构与权限边界](docs/architecture.md)

## 开发与反馈

[开发与测试](docs/development.md) · [桌面验收](docs/desktop-acceptance.md) · [安装包构建](https://github.com/GuoyuanSen/tracelens/actions/workflows/desktop.yml) · [提交问题](https://github.com/GuoyuanSen/tracelens/issues)

反馈时请提供操作系统、版本和脱敏复现步骤。请勿上传密钥、原始业务日志、客户信息或工作区数据库。

TraceLens 是独立开发的非官方项目，与微步在线及其他接入平台无官方隶属关系。产品名称和商标归各自权利人所有。
