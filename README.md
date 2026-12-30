![TraceLens 4.0 · 可信 AI 安全运营平台](docs/brand/banner-v4.svg)

# TraceLens 4.0 · 威胁透镜

**可信 AI 安全运营平台**

一张整改工单已经收到“处理完成”的回执，为什么还不能关单？TraceLens 把调查依据、责任人、审批记录、回执和复测结果放到同一条办理路径里。你可以核对 AI 引用的原始证据，找到缺少的环节，再决定是否关闭和继续跟踪。

[GitHub 仓库](https://github.com/GuoyuanSen/tracelens) · [最新正式版](https://github.com/GuoyuanSen/tracelens/releases/latest) · [v4.0.0 发布说明](https://github.com/GuoyuanSen/tracelens/releases/tag/v4.0.0) · [使用手册](docs/README.md) · [团队部署](docs/deployment.md) · [升级指南](docs/upgrade-v3.md) · [版本记录](CHANGELOG.md)

## 从一张工单开始

第一次使用可以先选 **运营分析 → 运营验收 → 复测缺证**，再切换到 **确认复发**。这两组内存演练无需接入真实数据源。下面是有授权记录时的办理路径。

1. **定位当前任务。** 打开「工作台」或「统一待办」，从逾期事项中选一张整改工单。也可以按 **⌘ K** 或 **Ctrl K** 输入工单编号、漏洞编号或资产名称。
2. **核对 AI 回答。** 打开「AI 调查助手」，询问“这张工单为什么不能关闭？”。点开引用核对原记录，查看反证、缺失的报告和下一步。未配置外部模型也能完成本地核查。
3. **补齐责任与证据。** 核对资产责任人和任务轮次。需要补证时，由有权限的同事提交脱敏报告编号。外部工单完成后，在 TraceLens 单独复核复测结论。
4. **查看运营验收。** 逐项核实调查、审批、回执、复测与复发跟踪。尚未关联或证据不足的环节会保留缺口。演练只用合成数据，不能代表生产环境的修复成效。

![合成案例的运营验收界面](docs/journey-400.png)

[首次演练](docs/journey.md) · [助手与证据引用](docs/context_ai.md) · [关联记录与返回](docs/detail-context.md) · [表格视图与通知](docs/saved-views.md)

## 下载安装

第一次体验建议选桌面安装包。已内置 Python，打开应用后使用浏览器访问本机工作台。演练不需要真实平台账号或模型密钥。

| 下载 | 适用环境 | 开始使用 |
| --- | --- | --- |
| [Windows x64 · EXE](https://github.com/GuoyuanSen/tracelens/releases/download/v4.0.0/TraceLens-Windows-x64-v4.0.0-Setup.exe) | 64 位 Windows | 运行安装向导，从开始菜单打开 TraceLens |
| [macOS · Apple 芯片](https://github.com/GuoyuanSen/tracelens/releases/download/v4.0.0/TraceLens-macOS-arm64-v4.0.0.dmg) | M 系列 Mac | 打开 DMG，将应用拖到“应用程序” |
| [macOS · Intel](https://github.com/GuoyuanSen/tracelens/releases/download/v4.0.0/TraceLens-macOS-x64-v4.0.0.dmg) | Intel Mac | 打开 DMG，将应用拖到“应用程序” |
| [Local 源码版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v4.0.0/TraceLens-Local-v4.0.0.zip) | Windows、macOS、Linux，Python 3.9+ | 解压后双击 `start.bat`、`start.command`，或运行 `python3 run.py` |
| [Team 私有部署版 · ZIP](https://github.com/GuoyuanSen/tracelens/releases/download/v4.0.0/TraceLens-Team-v4.0.0.zip) | 团队协作、内网或多租户环境 | 按[部署指南](docs/deployment.md)配置身份、HTTPS 和存储 |

Windows 安装包未使用发行证书签名。macOS 使用临时签名，未经 Apple 公证。请按组织策略安装，在[正式发布页](https://github.com/GuoyuanSen/tracelens/releases/tag/v4.0.0)核对 SHA-256。[如何选择版本](docs/edition-guide.md) · [本机端口与启动](docs/local.md)

## 按职责选择入口

| 你要完成的工作 | 入口 | 核对重点 |
| --- | --- | --- |
| 接班与分派 | [角色工作台](docs/workbench.md) · [统一待办](docs/inbox-usage.md) · [通知](docs/saved-views.md) | 责任人、时限和优先级 |
| 分析事件 | [同步质量](docs/quality.md) · [事件中心](docs/incidents.md) · [全局调查助手](docs/context_ai.md) | 来源范围、原始证据和反证 |
| 管理资产 | [CMDB 责任映射](docs/ownership.md) · [身份权限](docs/access.md) · [云资产](docs/cloud.md) | 稳定标识、归属冲突和人工确认 |
| 跟进整改 | [整改工单](docs/repairs.md) · [企业工单协同](docs/tickets.md) · [补证交接](docs/handoffs.md) | 回执对应的工单版本和独立复测 |
| 审核与复盘 | [运营验收](docs/journey.md) · [团队知识](docs/curation.md) · [研判评测](docs/grading.md) | 审批记录、适用范围、错误引用与人工纠正 |
| 评估治理成效 | [治理报告](docs/outcomes.md) · [风险例外与复发](docs/governance.md) | 统计期、样本分母、跟踪覆盖和缺失项 |
| 运维与交付 | [部署选型](docs/edition-guide.md) · [恢复演练](docs/reliability.md) · [MCP 接入](docs/mcp.md) | 账号边界、备份、恢复与工具授权 |

<details>
<summary>查看工作台和调查助手的演练画面</summary>

![工作台中的任务与优先级](docs/workbench-400.png)

![从当前工单核对依据与复测缺口](docs/assistant-400.png)

</details>

## 从 3.x 升级时需要留意

- 调查档案的个人视图只保留列、排序和分类筛选等配置。旧视图中的自由搜索词会移除。Team 中早期未绑定角色的视图需按当前身份重建。
- 数据源、工单、团队知识和验收记录各有授权范围。升级后先在隔离副本测试原账号、角色变化和只读用户，再恢复业务流量。
- 新增数据表需先完成初始化。降级应使用升级前的受保护备份，避免直接用旧程序写入升级后的数据库。

## 部署与升级

个人工作区默认在本机使用 SQLite。团队可选择单组织内网部署，或使用 PostgreSQL 17 管理多租户、共享会话与分布式调度。多客户视图只汇总获授权的工作区。单机 Compose 示例共用宿主机，跨主机容灾需要独立规划。

[部署选型](docs/edition-guide.md) · [OIDC 与权限](docs/identity.md) · [租户隔离](docs/tenants.md) · [集群部署](docs/cluster.md) · [Kubernetes](docs/kubernetes.md) · [运行诊断](docs/readiness.md)

**从旧版升级** 时，先停写并[备份](docs/backup.md)，保留现有数据目录和 MCP 配置。SQLite 启动时自动初始化。PostgreSQL 先执行 4.0.0 初始化任务，再更新同版 Web 和 Worker。恢复调度前先在隔离工作区验证读写和授权。[升级与回退清单](docs/upgrade-v3.md)

## 数据和操作边界

- **接入已有证据**　支持授权的 ThreatBook TDP 只读接口、DNS 和终端导出、已有漏洞报告、云资源清单与外部变更记录。Jira、ServiceNow、GitLab CI 和 Jenkins 适配器按指定编号读取结果。通用 Webhook 与补丁回执通过工作区导入。[数据接入](docs/fusion.md) · [企业平台配置](docs/integration-config.md)
- **模型与复核**　没有外部模型时，仍可使用本地规则、演练和证据复核。外部模型是可选能力，使用前核对接收方、数据预览和授权。MCP 默认关闭，启用后请限制工具和工作区范围。[模型管理](docs/management.md) · [MCP 接入](docs/mcp.md)
- **变更责任**　TraceLens 不主动扫描设备、安装补丁、触发生产流水线或执行回退。人工审批、风险接受、模拟通过和平台报告成功各有不同含义。实际关闭需要独立的复测与人工判断。
- **私有数据**　部署主机和数据库管理员属于受信运维人员。密钥和备份没有应用层加密，请限制目录访问并妥善保管备份。[架构与权限边界](docs/architecture.md)

## 开发与反馈

[开发与测试](docs/development.md) · [桌面验收](docs/desktop-acceptance.md) · [安装包构建](https://github.com/GuoyuanSen/tracelens/actions/workflows/desktop.yml) · [提交问题](https://github.com/GuoyuanSen/tracelens/issues)

反馈时请提供操作系统、版本和脱敏复现步骤。请勿上传密钥、原始业务日志、客户信息或工作区数据库。

TraceLens 是独立开发的非官方项目，与微步在线及其他接入平台无官方隶属关系。产品名称和商标归各自权利人所有。
