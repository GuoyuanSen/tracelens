# 本地开发与测试

以下命令在完整源码仓库执行。使用 Python 3.12 虚拟环境执行 `python3 -m pip install "PyJWT[crypto]==2.15.1"` 可运行完整的 Team 签名验证测试。无此依赖时跳过该项，Local 运行不需要额外依赖。

```bash
python3 -m unittest discover -s tests -v
for file in tracelens/static/*.js; do node --input-type=module --check < "$file"; done
python3 scripts/verify_mcp.py
python3 scripts/package.py
```

可选浏览器回归使用 Node.js 18+、本机 Chrome 与 playwright-core 1.57。在独立验证目录安装该模块后，从仓库根目录执行 `NODE_PATH=build/qa/node_modules node scripts/verify_roadmap.cjs`（按实际安装路径调整 NODE_PATH）。脚本使用临时数据和回环随机端口，覆盖分派、回执、复发重开、画像引用、窄屏布局、报告下载、追问、单工作区看板、策略审批及回放。

桌面导航和跨页操作的专项回归可在同一环境执行。脚本使用合成证据。Team 界面用例会模拟登录和权限响应，真实数据库隔离另由 PostgreSQL 集成测试覆盖。

```bash
export NODE_PATH="$PWD/build/qa/node_modules"
node scripts/verify_navigation.cjs
node scripts/verify_event_tools.cjs
node scripts/verify_handoffs.cjs
node scripts/verify_vulns_ui.cjs
node scripts/verify_vulns.cjs
node scripts/verify_repairs_ui.cjs
node scripts/verify_repair_flow.cjs
node scripts/verify_governance_ui.cjs
node scripts/verify_governance.cjs
node scripts/verify_rollouts_ui.cjs
node scripts/verify_rollouts.cjs
node scripts/verify_integrations.cjs
node scripts/verify_integrations_ui.cjs
```

多租户和集群测试需要专用可清空 PostgreSQL 实例并使用 `TRACELENS_TEST_POSTGRES=1`。测试会创建角色和持久化合成租户，请不要指向日常或生产数据库。按 `.github/workflows/test.yml` 的独立 PostgreSQL 任务安装依赖、提供测试密码和连接参数。新增持久化表或字段时需要同步 `pgschema.json`、离线迁移和两种后端的测试。

在安装 Helm 3 和 PyYAML 的环境执行 `python3 scripts/check_helm.py` 检查渲染结果、权限边界、可选资源和无效参数。使用 promtool 从 `monitoring` 目录运行 `promtool test rules alerts-test.yaml` 验证规则触发和恢复。Kubernetes 实机测试见[部署指南](kubernetes.md)。

从完整源码目录运行打包脚本可在 `dist/` 生成 Local 和 Team 两份 ZIP。脚本使用固定文件清单，排除账号、个人配置和运行数据。

测试覆盖工作台、个人视图、历史快照导出、备份恢复、模板审核与安装隔离、修订更新、并行时间去重、分位数、演练隔离、独立审批、会签阈值、并发领取、超时改派、断点恢复、证据变更、权限隔离、剧本拓扑、分支、版本锁定、定时与值守触发、授权与失败重试、分项评分、旧任务有限回放、失败重试、匿名评审与模型对照、角色版本、团队阶段、独立模型与配额、字段权限、协同调查预算、单次 AI 授权、角色重试、跨进程暂停恢复、图谱路径、STIX 版本与撤销、TAXII 分页回滚、多实例隔离、导入和融合、缓存与出站控制、旧档案索引、身份冲突、失效与审核、MCP 权限与隔离、跨进程调查、定时复查、并发抢占、通知格式、每日简报、自主调查排序、预算、停止、档案隔离、签名、目标角色、归并边界、IP/域名查询、双向关联、数据覆盖、来源哈希、结构化 AI 输出、处置复查、历史档案兼容、并发存档、凭据隐藏与跨站防护。测试不连接真实 TDP 或模型服务。

```text
tracelens/
  repairs.py         私有整改工单、流转和时限调度
  repair_desk.py     站内分派与脱敏回执
  repair_verify.py   复测证据核对
  repair_sla.py      时限与按时关闭率
  vulns.py           漏洞治理工作区、情报缓存与授权操作
  vuln_store.py      导入、映射、去重、状态及操作历史
  vuln_risk.py       情报摘录与可解释的本地优先级
  vuln_links.py      资产身份和事件关联
  vuln_advisor.py    四角色研判、单次授权模型补充及导出
  autonomy.py       自主安全运营
  mssp.py       客户运营
  copilot.py       调查助手
  value.py       价值驾驶舱
  chain.py       攻击链与资产画像
  remedy.py       风险处置与验证
  incidents.py       事件索引、人工研判、静默和来源证据验证
  triage.py          本地特征、近邻分类和风险规则
  workspace.py       工作台、个人筛选视图和批量档案状态变更
  server.py          本机 HTTP 服务与共用业务接口
  connectors.py      实例、凭据隔离、查询配额与运行状态
  indicators.py      规范化、微步只读适配、去重和融合
  providers.py       VirusTotal、AbuseIPDB 与企业情报网关
  telemetry.py       DNS 和终端事件、时间线和证据索引
  graph.py           有界图谱、证据路径和影响范围
  exchange.py        本地交换索引、预览、共享限制和操作记录
  stixio.py          STIX 2.1 常用对象子集
  taxii.py           HTTPS 集合发现、只读分页与同步周期
  intelligence.py    本地情报、按平台存储的缓存与关联证据
  memory.py          人工研判、知识审核与历史关联
  memory_index.py    SQLite 快照、实体与全文检索索引
  mcp_protocol.py    stdio 和 Streamable HTTP
  mcp_gateway.py     访问令牌、预算、审计与隔离演练
  mcp_tools.py       90 个工具的参数定义与脱敏输出
  watch.py           定时复查、增量对照和每日简报
  notify.py          按任务订阅的统计通知
  agent.py           证据排序、多步查询与停止控制
  market.py          个人和团队模板、版本审核、依赖映射和草稿安装
  operations.py      流程与协作指标、趋势、耗时分布和优化建议
  opsclock.py        节点计时和重叠等待区间去重
  desk.py            任务分派、会签、成员权限、站内通知和协作审计
  handoffs.py        人工节点的持久化等待与断点恢复
  playbooks.py       剧本模板、连线校验与发布版本
  workflow.py        运行调度、触发器、执行记录与版本对比
  workflow_steps.py  证据处理、条件判断与各节点输出
  collaboration.py   协同计划、共享预算、任务控制和可追溯报告
  analysts.py        共享证据、专业分析和交叉复核
  adviser.py         单次预览授权、角色提示和模型引用校验
  profiles.py        角色与团队版本、字段过滤和只读能力组合
  models.py          独立模型、凭据、接收方限制、额度与使用统计
  evaluation.py      评估中心、审核入库与趋势
  replay.py          阶段快照、证据增量与有限回放
  quality.py         分项计分和适用范围
  comparison.py      固定输入、匿名评审和同组对比
  benchmarks.py      12 个标准合成案例和标注校验
  team.py            私有部署版入口与账号工作区
  demo.py            显式选择的合成案例演练
  tdp.py             只读 TDP 适配、签名与错误处理
  investigation.py   证据归一化、复查和报告
  evidence.py        角色识别、归并、来源追溯与处置对比
  storage.py         本机配置与 SQLite 存储
  ai.py              可选模型分析与证据摘要
  static/            网页界面，无远端 CDN 依赖
    shell.js         导航、搜索、主题、系统检查和统一调查入口
    workspace.js     首次体验与任务工作台
    library.js       个人档案列表、视图和导出
    product.css      界面令牌、桌面与窄屏布局
```

详细设计见 [架构与边界](architecture.md)。

## 企业治理与桌面验收

在本地设置好上面的 Playwright 环境后，可按模块运行 `node scripts/verify_asset_flow.cjs` 等端到端流程。以下命令依次运行现有桌面回归，遇到错误后停止。脚本仅使用合成数据或临时工作区，部分流程会在回环地址启动短时服务。

```bash
for script in scripts/verify_*.cjs; do
  node "$script" || exit 1
done
```

运行前按需设置 `TL_SHOTS` 指向临时截图目录。请在隔离的 PostgreSQL 实例上验证跨租户用例，避免复用已部署的数据目录。参见[桌面验收](desktop-acceptance.md)、[查询规模测试](governance-scale.md)及[值守隔离](watch-resilience.md)。

## 工作台与全局搜索验收

```bash
node scripts/verify_workbench_ui.cjs
node scripts/verify_inbox_ui.cjs
node scripts/verify_omnibox_ui.cjs
node scripts/verify_priority_flow.cjs
```

最后一项使用临时 Local 服务、两张超期工单和一张临近截止的工单，核对视角偏好、工作台筛选、原路返回、补证接收、原工单期限与编号查找。跨账号补证权限见 `tests/test_supplements.py` 中的临时 PostgreSQL 用例。
