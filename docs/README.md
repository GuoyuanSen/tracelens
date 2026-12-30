# TraceLens · 威胁透镜 使用手册

**AI 驱动的企业安全运营与风险治理平台** · v5.0.0

TraceLens 帮助你从已有告警、调查快照、资产台账和整改回执中找到要核查的事项。打开 **运营概览** 查看当前工作区的优先事项，进入对应页面查原始依据，再从 **工作台** 继续办理个人任务。

## 5.0 办理路径

| 工作 | 操作入口 |
| --- | --- |
| 接班、选定本轮对象 | [工作台与统一待办](shift.md) · [导航与检索](navigation.md) |
| 从证据到验收 | [关联与交接](relations.md) · [直接整改、事件处置和例外](policies.md) · [完整调查链](journey.md) |
| 企业交接 | [增量接入](feeds.md) · [回写包与回执](handover.md) |
| 核查 AI 判断 | [报告对照与草稿](brief.md) · [策略准入与独立审核](assurance.md) |
| 验证成效 | [组织治理](portfolio.md) · [四周试点对照](pilots.md) |
| 安装升级 | [交付检查](delivery.md) · [升级与回退](upgrade-v3.md) · [签名说明](signing-guide.md) |

## 历史功能指南

- [v4.0.0 · 可信 AI 安全运营平台](journey.md)
- [v3.9.0 · 交付加固、压测与备份恢复](reliability.md)
- [v3.8.0 · 风险趋势与治理成效](outcomes.md)
- [v3.7.0 · AI 研判质量与人工纠正](grading.md)
- [v3.6.0 · 团队知识共享与独立评审](curation.md)
- [v3.5.0 · 企业工单协同与结果回收](tickets.md)
- [v3.4.0 · CMDB 与资产责任映射](ownership.md)
- [v3.3.0 · 数据源接入与同步质量](quality.md)
- [v3.2.0 · 全局 AI 调查助手](context_ai.md)
- [v3.1.2 · 表格视图、批量预览与通知中心](saved-views.md)
- [v3.1.1 · 统一详情与跨模块返回](detail-context.md)

## 工作台与协作

[角色工作台](workbench.md) · [导航快捷键](navigation.md) · [统一待办](inbox-usage.md) · [权限与计数](inbox.md) · [补证交接](handoffs.md) · [全局搜索](global-search.md) · [产品规划](roadmap.md)

## 从这里开始

| 你的情况 | 第一步 | 接下来 |
| --- | --- | --- |
| 第一次使用，想在本机试用 | [按系统选择安装包](edition-guide.md#选择安装包) | [用合成事件完成第一次核查](product.md#首次使用)，无需 TDP 或模型密钥 |
| 已有团队站点 | 用管理员提供的 HTTPS 地址和个人账号登录 | [确认租户与权限](edition-guide.md#谁负责什么)，再看[当班任务](product.md#处理当班任务) |
| 正在升级旧版 | [先确定由谁升级](upgrade-v3.md) | [备份](backup.md) → [升级后核对](upgrade-v3.md#恢复使用前的检查) → [必要时回退](upgrade-v3.md#回退) |
| 准备为组织部署 | [比较 Local 和 Team](edition-guide.md) | [单组织部署](deployment.md#在部署主机上启动)或[多租户部署](tenants.md) |

## 当班调查与协作

| 想解决的问题 | 指南 |
| --- | --- |
| 先处理什么，哪些数据还缺失 | [运营概览](hub.md) · [工作台与调查档案](product.md) · [运行诊断](readiness.md) |
| 多条告警是否指向同一件事 | [智能事件中心](incidents.md) · [资产画像与攻击链](chain.md) · [跨平台关联](correlations.md) |
| 一次外连发生在拦截前还是拦截后 | [离线调查案例](demo-case.md) · [证据关联](fusion.md) · [调查助手](copilot.md) |
| 哪些证据能支持或推翻初判 | [情报融合](intelligence.md) · [关系图谱与交换](exchange.md) · [多 Agent 协同](collaboration.md) |
| 谁来复核，处置后还要看什么 | [任务分派与审批](desk.md) · [处置验证](remedy.md) · [持续值守](watch.md) |

## 风险治理与整改

| 想解决的问题 | 指南 |
| --- | --- |
| 哪些资产需要先核实 | [资产治理](assets.md) · [身份风险与权限治理](access.md) · [云与容器治理](cloud.md) |
| 报告中的哪条记录应先跟进 | [导入已有报告与研判](vulnerabilities.md) · [修复方案与分批模拟](rollouts.md) |
| 工单办到哪一步，证据是否足够 | [整改工单与独立复测](repairs.md) · [读取外部回执](integrations.md) · [变更观察与回退记录](changes.md) |
| 如何处理复发、延期和风险接受 | [复发核实与例外审批](governance.md) |

**模拟通过、外部回执和复测通过是三种不同的结果。** TraceLens 不主动扫描资产、安装补丁或执行生产变更。实际处置由获授权人员另行完成，验收时请核对独立证据。

## 运营与复盘

| 任务 | 指南 |
| --- | --- |
| 在已有快照上组织分析和复核 | [Agent 编排](orchestration.md) · [自主安全运营](autonomy.md) · [角色与模型](management.md) |
| 复用经验，安排固定流程 | [历史案例与调查记忆](memory.md) · [运营知识库](runbooks.md) · [剧本编排](playbooks.md) |
| 复盘办结情况与执行质量 | [价值驾驶舱](value.md) · [评测与回放](evaluation.md) · [模板市场与运营报表](operations.md) |
| 按客户查看授权范围内的汇总 | [客户运营](mssp.md) · [套餐、订阅与用量](saas.md) |

## 配置与维护

- **个人设置**　[本机启动与数据目录](local.md) · [系统检查与常见问题](product.md#系统检查) · [MCP 接入](mcp.md)
- **团队管理**　[企业登录、角色与安全审计](identity.md) · [集成配置](integration-config.md) · [租户与配额](tenants.md)
- **部署运维**　[备份、恢复与回退](backup.md) · [Compose 集群](cluster.md) · [Kubernetes 与监控](kubernetes.md)
- **维护与开发**　[系统架构](architecture.md) · [测试和打包](development.md) · [版本历史](../CHANGELOG.md) · [项目仓库](https://github.com/GuoyuanSen/tracelens)

## 样例数据

体验内置演练时直接在页面载入样例。练习文件导入请另建隔离的测试工作区，按对应指南选择允许导入的来源，避免样例混入日常台账。演练空间不得录入业务数据或密钥。

- [DNS](dns.csv) · [终端](endpoint.csv) · [情报指标](indicators.csv) · [可导入的最小剧本](playbooks.md#跨工作区复用)
- [漏洞报告](vuln-report.csv) · [资产台账](vuln-assets.csv) · [CycloneDX](vuln-bom.json) · [导入说明](vulnerabilities.md#导入已有报告)

## 品牌资源

[5.0 产品说明](../README.md) · [应用标识](../tracelens/static/favicon.svg) · [5.0 横幅](brand/banner-v5.svg)

TraceLens 是独立的非官方项目，未获 ThreatBook 官方背书。ThreatBook 与 TDP 名称仅用于说明[兼容目标](local.md#结果覆盖与兼容性)。
