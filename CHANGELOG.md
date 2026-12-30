# TraceLens 版本记录

从版本号查看对应的发布说明、历史源码和下载文件。当前安装请看 [README](README.md)，升级前请阅读[备份指南](docs/backup.md)。

## [v5.0.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v5.0.0) · 企业安全运营与风险治理

- 重排六个业务入口，聚焦同一办理对象。可保存经确认的证据关系，撤回后停止引用。
- 区分直接整改、事件处置与风险例外。优先展示风险结论、首个断点及下一步，证据完整度单列。
- 支持企业数据增量预览、隔离重试、跨团队交接、单次授权的离线投递和回执核验。
- 对比报告变化、准备复核草稿，核查成对样本与策略准入，按授权汇总组织治理成效。
- 新增交付检查、试点工具及脱敏导出。真实客户试点、企业签名与生产接收端需要独立验证。

[5.0 使用说明](docs/README.md) · [升级注意事项](docs/upgrade-v3.md)

## [v4.0.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v4.0.0) · 可信 AI 安全运营平台

- 运营验收把调查、人工核查、审批、整改、回执、复测、关闭和复发跟踪串联起来，可回查源记录和导出脱敏清单。
- 全局调查助手支持引用核对、反证与缺口提示。AI 研判质量模块可重放相同样本并记录人工纠正。
- 整合 CMDB 责任映射、企业工单结果回收、受控团队知识共享和风险成效报告。
- 保留 TraceLens 仓库地址、数据目录、桌面应用标识和 MCP 配置。更新产品定位、入口说明、升级指南及分发检查。
- 本次验收使用合成案例和隔离数据库。实际部署的授权、运行规模及处置成效仍需在目标环境独立验证。

[使用说明](docs/journey.md)

## [v3.9.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.9.0) · 交付加固、压测与备份恢复

- 强化 SQLite 冷备份校验，限制解压容量、重复条目和覆盖风险。出错时保留原数据。
- 提供可复现的本机合成压测、冷备恢复和升级回退命令。结果包含样本规模、尾部耗时和持久化写入核对。
- 发布方可使用自有发行身份为桌面应用签名并检查分发条件。本版没有启用 Windows 发行签名，Mac 使用临时签名，未经 Apple 公证。

[使用说明](docs/reliability.md)

## [v3.8.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.8.0) · 风险趋势与治理成效

- 按 7、30 或 90 天周期查看趋势，核对样本、分母、对照期间和排除项，支持按资产追溯。
- 满观察期、有跟踪证据和尚未结束复核的工单分别统计。保留复发原因核对与修订记录。
- 导出前复核当前工作区、权限及数据版本。报告使用脱敏统计，个人数据不代表组织整体成效。

[使用说明](docs/outcomes.md)

## [v3.7.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.7.0) · AI 研判质量与人工纠正

- 从已有记录或授权样本对齐案例和轮次。存档前核对配对数、版本和缺失项。
- 标出无效引用、反证引用错误、误判和漏项，允许人工复核与纠正。保留原始结论、修订和审核依据。
- 按批次查看结果和统计口径。重放只用已有材料，不调用外部模型，不修改原调查结果。

[使用说明](docs/grading.md)

## [v3.6.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.6.0) · 团队知识共享与独立评审

- 个人工作区和团队共享稿独立存放。Local 可以保存和预览草稿，不会产生虚假的团队批准。
- Team 逐版指定审核人，作者不能审核自己的共享稿。按账号、租户、数据来源和适用范围限制检索。
- 引用前重查授权与当前版本。撤回、到期、依据失效或权限收回后，停止提供旧内容。

[使用说明](docs/curation.md)

## [v3.5.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.5.0) · 企业工单协同与结果回收

- 关联原有企业集成记录或生成可交付的脱敏交换文件，按期限查看待跟进的工单。
- 通过站内通知催办和升级，记录经办人、操作时间与处理结果。
- 支持从已有集成及人工回执回收结果，检查重复、版本冲突及撤销状态。外部平台完成不等于本地关单。

[使用说明](docs/tickets.md)

## [v3.4.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.4.0) · CMDB 与资产责任映射

- 导入 CMDB 快照前预览字段、增量和冲突。标识不足、重名或多个候选人时保留人工核对。
- 用当前资产编号和稳定标识定位原始证据，确认或撤销责任记录，跟踪变更原因和版本。
- 重复提交不重复计入，遇到新版本要求重新核对。责任映射不授予账号权限，也不直接改变工单。

[使用说明](docs/ownership.md)

## [v3.3.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.3.0) · 数据源接入与同步质量

- 数据源与同步质量入口展示当前来源、最近状态及处理范围，未授权和无数据分开提示。
- 支持 OneDNS、OneSEC 和 EDR 的本地日志批次，提交前检查输入、来源和预计写入范围。
- 保存已确认的处理进度，修正后从断点继续。按证据去重，保留迟到事件并统计陈旧情况。
- 恢复前核对已处理部分与留存证据，遇到冲突停止写入。主动连接和自动调度沿用原有授权。

[使用说明](docs/quality.md)

## [v3.2.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.2.0) · 全局 AI 调查助手

- 顶栏和对象预览提供调查助手入口，支持切换对象、追问和跳转原始证据，保留原事件调查助手。
- 本地规则核对当前轮次的回执、办理人和复测结果。跨模块查阅不会改写工单或触发处置。
- 可选模型复核先展示脱敏内容和发送范围。每次发送单独确认，复核建议必须引用已提供的选项和依据，失效授权或来源变更后放弃结果。
- 演练和离线场景只使用本地判断。模型测试采用模拟响应，不包含生产数据。

[使用说明](docs/context_ai.md)

## [v3.1.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.1.2) · 表格视图、批量预览与通知中心

- 调查档案和整改工单可选列、排列、固定列与操作区。个人视图按账号、角色、数据来源和租户隔离。
- 最多选择 100 份档案预览状态变更，显示将跳过的项目和原因。提交后区分更新、跳过、失败和待复核。
- 从顶部铃铛打开通知中心，按已读状态和类型筛选，查看原任务后返回，或只标记选中通知。
- 升级前请备份保存视图。旧视图中的搜索词会被清除，Team 旧视图因缺少创建时的角色信息需按当前身份重新保存。

[使用说明](docs/saved-views.md)

## [v3.1.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.1.1) · 统一详情与跨模块返回

- 修复 Local ZIP 在干净环境中缺少身份模块导致的启动错误，两个 ZIP 打包后均解压并独立启动检查。
- 工单、事件、漏洞与协作任务采用一致的详情层次。列表可快速查看，深入核对时打开完整详情。
- 从列表进入关联对象时保留本标签页的来源。浏览器后退、前进与站内返回分别恢复对应的访问路径。
- 返回待办后重新读取授权数据，恢复筛选、排序、选中项、滚动位置与键盘焦点。账号或授权范围变化后清除旧上下文。
- 工单详情对照整改前后的报告。快速查看不代替审批、复测或关单，实际操作保留原有校验。

[使用说明](docs/detail-context.md)

## [v3.1.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.1.0) · 角色化工作台与统一待办

- 按身份推荐工作台视角，提供优先事项、分类入口、临期提示和协作办理。
- 工作台、运营概览与统一待办常驻导航。按 ⌘ K / Ctrl K 检索功能和十类授权业务记录。
- 待办列表与详情联动，返回后恢复筛选。整改工单支持补证派发、接单、编号提交与核收，保持原有 SLA 和独立复测要求。
- 重整深浅主题、顶部搜索、导航层次和键盘操作。升级 Team PostgreSQL 前请先备份并运行本版初始化。

[使用手册](docs/workbench.md) · [补证交接](docs/handoffs.md) · [升级和回退](docs/upgrade-v3.md)

## [v3.0.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.0.0) · 威胁透镜｜企业安全运营与风险治理

- 统一运营概览汇总当前工作区的调查、治理和运营事项，支持按优先动作回到业务记录。
- 更新工作台、关于、登录和桌面品牌，整合 2.x 的多源调查、Agent 编排、风险复核、整改跟踪与运行诊断入口。
- 保留旧数据位置、MCP 配置和已有深链。重写手册，补充版本选择、升级与回退说明。

[3.0 发布说明](https://github.com/GuoyuanSen/tracelens/releases/tag/v3.0.0) · [升级指南](docs/upgrade-v3.md) · [运营概览](docs/hub.md)

## [v2.9.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.9.0) · 运行诊断、性能与桌面体验

- 增加只读运行诊断，区分已核实状态、需要处理和信息不足，支持脱敏导出。
- 优化治理台账查询和定时任务的故障隔离，保留账号、租户和来源边界。
- 整理桌面导航与入口，在不同宽度和双主题下验证工作区。

[使用指南](docs/readiness.md) · [升级步骤](docs/deployment.md)

## [v2.8.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.8.0) · 安全运营 Agent 编排与管理

- 选择工作区已有的调查快照和分析角色，复用模板或调整执行次序。
- 固定引用依据，记录每个 Agent 的输入范围、分析结果和证据缺口，支持暂停、继续与取消。
- 最后由独立复核角色检查依据；报告可脱敏导出，保留逐步回放。

[使用指南](docs/orchestration.md) · [升级步骤](docs/deployment.md)

## [v2.7.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.7.0) · 跨平台事件关联

- 按资产身份、已有指标和时间顺序归并多平台证据，展示匹配与冲突原因。
- 对候选关联进行人工确认、排除或重开，证据变化后重新核对。
- 保留原始事件标识的授权内回链和去敏汇总，明确区分线索与人工结论。

[使用指南](docs/correlations.md) · [升级步骤](docs/deployment.md)

## [v2.6.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.6.0) · 安全运营知识库

- 将已授权的经验整理为有来源、适用条件与复核期限的知识条目。
- 草稿提交复核后发布，修改保留版本历史，过期、退役或未复核内容不进入有效检索。
- 支持中文关键词和标签检索，标出匹配依据，可回查引用的版本。

[使用指南](docs/runbooks.md) · [升级步骤](docs/deployment.md)

## [v2.5.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.5.0) · 云与容器安全治理

- 预览并导入已有云资源、容器工作负载和策略结果，按账号、区域、集群及命名空间区分同名对象。
- 对照已提供的配置和风险标记整理核对顺序，未提供的字段保持未知。
- 记录责任人、复核意见和证据变化，输出脱敏治理报告。

[使用指南](docs/cloud.md) · [升级步骤](docs/deployment.md)

## [v2.4.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.4.0) · 身份风险与权限治理

- 按当前授权范围核对账号、实际能力和协作角色，标出高权限和职责冲突。
- 登记授权依据、复核人和期限，角色变化后自动要求重新确认。
- 敏感标识仅在授权工作区展示，权限治理报告采用脱敏汇总。

[使用指南](docs/access.md) · [升级步骤](docs/deployment.md)

## [v2.3.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.3.0) · AI 资产安全治理

- 按稳定资产标识汇总报告、关联事件、超期整改与复发记录，单独列出身份冲突。
- 从优先级追溯判断依据和材料缺口，登记业务责任人和复核期限。
- 证据变化时提示重新复核，保留历史，可导出脱敏报告。

[使用指南](docs/assets.md) · [升级步骤](docs/deployment.md)

## [v2.2.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.2.2) · 灰度变更、回退记录与效果评估

- 基于已有工单与关联的外部记录生成分批观察计划，从一项试点开始，逐批核对真实回执。
- 业务健康异常或执行结果失败时停批，记录人工回退核对依据。旧回执和缺失证据不能放行。
- 新增观察指标、历史记录和脱敏 Markdown 报告。观察不会改写原始工单或触发外部操作。

[使用指南](docs/changes.md) · [升级步骤](docs/deployment.md)

## [v2.2.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.2.1) · 企业平台接入与整改结果同步

- 集成中心支持关联 Jira、ServiceNow、GitLab CI 与 Jenkins 的已有记录，导入通用 Webhook 和补丁回执。
- 按授权手动或定时读取任务结果，保留同步时间、状态和历史，可暂停和恢复。
- 外部成功只作为核对依据，工单关闭仍需要独立复测与人工验收。

[使用指南](docs/integrations.md) · [升级步骤](docs/deployment.md)

## [v2.2.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.2.0) · AI 漏洞修复与自动化整改

- AI 修复中心从已有报告生成结构化修复方案。预检目标、版本依据、重复资产、未结工单和例外。支持复用核对模板及可选的单次模型复核。
- 新增离线模拟审批，绑定计划摘要、窗口与审批人。Team 独立审批，P1 至少两人会签。
- 单项试点后按批模拟，支持暂停、恢复、撤销、失败停批与超时补证。回放各批结果并导出脱敏 Markdown。
- 模拟不会修改目标设备或真实工单。旧数据和 MCP 配置沿用。[使用指南](docs/rollouts.md) · [升级说明](docs/deployment.md)

## [v2.1.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.1.2) · 复发检测、风险接受与例外审批

- 验证关闭后，用后续报告的实际观测时间比对复发。可确认、排除、回看历史证据，确认后另行发起整改。
- 风险接受、暂缓整改、误报和工单延期进入限期审批。支持续期、撤销、到期提醒和依据变化后重新申请。
- Team 支持独立审批及 P1 多人会签。模型仅可在单次授权后辅助选择优先复核项。
- 优化并发刷新与历史报告重放，增加 30 天复发统计和补偿措施覆盖率。[使用指南](docs/governance.md) · [部署升级](docs/deployment.md)

## [v2.1.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.1.1) · 整改工单与修复验证

- 从已确认的漏洞记录发起整改。支持责任人分派、改派、回执、退回重办与人工复核关闭。
- 工单中心展示 SLA 剩余时间、临期、逾期和按时关闭率。站内提醒按阶段去重。
- 修复验证 Agent 只读核对已有复测证据，保留每轮核对结果与依据。复测通过后须经发起人复核。
- SQLite 自动建表，PostgreSQL 先执行新版初始化。[操作指南](docs/repairs.md) · [升级步骤](docs/deployment.md)

## [v2.1.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.1.0) · 漏洞治理与 AI 研判

- 新增漏洞中心、AI 研判和修复建议三页。支持报告与台账映射、CycloneDX 中的显式漏洞、去重、批量处理和操作历史。
- 结合已授权的资产和事件证据，分开呈现威胁情报、影响确认与本地处置优先级。支持离线导入及按次授权的 CVE 元数据同步。
- 四角色本地分析、模型单次复核、整改建议和脱敏 Markdown 导出。保留人工核实与审批边界。
- PostgreSQL 部署需先运行新版本初始化。详见[升级步骤](docs/deployment.md)和[演练](docs/vulnerabilities.md)。

## [v2.0.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.0.1) · 桌面导航与事件调查

- 新增可折叠左侧导航、收藏和最近访问。使用全局搜索或既有页面链接继续工作。
- 在当前事件查看资产画像、提问和追溯证据，低频变更操作集中到更多菜单。
- 办理回执和审批后可返回来源任务。直接打开关系图谱时可以先选择调查目标。
- 沿用 v2.0.0 的存储和审批规则。[工作台指南](docs/product.md) · [下载与升级](README.md#下载安装)

## [v2.0.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.0.0) · 自主安全运营

基于高优先级事件、覆盖缺口和疑似复发申请人工审批，按预算运行只读剧本，支持暂停、失败保护和逐步回放。 [使用说明](docs/autonomy.md)

v2.0.0 集成以下五个里程碑。v1.5.0 至 v1.9.0 标签用于查看对应源码。安装包和两份 ZIP 统一在 [v2.0.0 发布页](https://github.com/GuoyuanSen/tracelens/releases/tag/v2.0.0) 下载。

## [v1.9.0](https://github.com/GuoyuanSen/tracelens/tree/v1.9.0) · 客户运营（开发里程碑）

按逐户授权汇总个人工作区，区分演练与正式来源。切换后办理任务，按授权导出客户报告。 [使用说明](docs/mssp.md)

## [v1.8.0](https://github.com/GuoyuanSen/tracelens/tree/v1.8.0) · 调查助手（开发里程碑）

从事件发起中文只读提问和上下文追问，核对证据原文。默认使用本地规则，可逐次授权脱敏模型分析。 [使用说明](docs/copilot.md)

## [v1.7.0](https://github.com/GuoyuanSen/tracelens/tree/v1.7.0) · 价值驾驶舱（开发里程碑）

按时间、优先级和资产核对降噪、响应、验证、复发与缺口，导出仅含汇总的管理报告。 [使用说明](docs/value.md)

## [v1.6.0](https://github.com/GuoyuanSen/tracelens/tree/v1.6.0) · 攻击链与资产画像（开发里程碑）

沿同一资产回溯行为和来源，区分观测事实与时间关联推断，按风险构成、趋势及处置历史核查。 [使用说明](docs/chain.md)

## [v1.5.0](https://github.com/GuoyuanSen/tracelens/tree/v1.5.0) · 风险处置与验证（开发里程碑）

按事件资产分派协作任务，登记回执并用只读证据复查。支持定时观察、人工验证关闭和疑似复发重开。 [使用说明](docs/remedy.md)

## [v1.4.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.4.0) · 智能事件中心

新增事件队列、只读同步、跨快照去重、短时信号折叠、事件聚合和原始证据追溯。支持人工研判、合并拆分、限时静默、相似案例与操作记录。本地近邻分类器自动生成复核优先级。外部模型按次授权，校验输出的结构与引用。

[使用与升级](docs/incidents.md)。跨平台与成员工作区隔离。使用 PostgreSQL 时先运行新版数据库初始化任务。

## [v1.3.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.3.0) · SaaS 运营中心与租户订阅

PostgreSQL Team 新增运营概览、套餐版本、租户订阅、按月用量与运营审计。支持试用转正、到期停用、续期和租户管理员自查。套餐可控制成员、存储、并发、月新增档案、剧本和模型额度。真实来源与演练档案分开统计。历史租户保持原有手动配额。未接入支付与结算。

[运营指南](docs/saas.md) · [升级与回退](docs/saas.md#升级与回退)

## [v1.2.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.2.0) · Kubernetes 与运行监控

Team 新增 Helm Chart，支持 Web 与 Worker 分别部署、探针、排空、滚动更新、可选 HPA 和网络策略。平台管理员可在集群管理中查看调度趋势和指标抓取状态。附带 Prometheus 配置、8 条告警、Grafana 看板和 Compose 监控叠加文件。Local 与原有 Team 启动方式保留。

[镜像准备、部署、升级与监控](docs/kubernetes.md)。首次升级前备份 PostgreSQL，由初始化任务增加临时节点标记。Helm 回滚不撤销业务数据和独立密钥变更。

## [v1.1.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.1.2) · 应用高可用与集群管理中心

Team 新增独立集群部署文件，支持 Web 故障切换、共享会话和跨节点 OIDC 回调。Worker 通过 PostgreSQL 队列领取任务，执行租约与代次校验保护接管后的结果。加入节点排空、并发和优先级管理、外发结果核实与故障记录。Local、SQLite Team 和原有 PostgreSQL 单实例继续可用。

[集群部署、升级与恢复](docs/cluster.md)。本版集群配置仍需外部保障主机、数据库和入口的可用性。

## [v1.1.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.1.1) · PostgreSQL 与多租户

Team 新增可选 PostgreSQL 部署、租户管理中心、管理员移交、成员与工作区切换，以及成员、业务存储和并行调查配额。数据库强制执行租户和个人工作区行级策略。停用租户后旧会话和 MCP 授权失效。支持 v1.1.0 SQLite 工作区停服迁移、逐表摘要校验和待审批流程复核。Local 和标准 Team 延续原存储方式。

[部署、迁移与限制](docs/tenants.md) · [备份指南](docs/backup.md)

## [v1.1.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.1.0) · Team 企业身份与权限管理

新增 OIDC 授权码与 PKCE 登录、MFA 声明校验、本地与企业混合登录、组织分组、协作职责与自定义功能权限。支持查看会话、强制下线、停用成员、撤销旧 MCP 授权和集中安全审计。桌面与 Local 继续免登录。

升级时同步替换网关与应用，核对 `TEAM_REVIEW_ADMINS`。默认沿用本地账号。请在首次企业登录前按[身份管理指南](docs/identity.md)完成旧工作区绑定。Team 仍为单组织、单实例。

## [v1.0.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v1.0.0) · 品牌与工作台重构

统一六个业务入口、角色工作队列和四种调查方式。加入全局搜索、深浅主题、个人视图、批量状态调整、快照报告预览、系统检查和离线备份工具。

## [v0.9.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.9.2) · 模板市场与运营分析

20 个内置模板、耗时热力图和趋势报表。

## [v0.9.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.9.1) · 人工协作

分派、补证、会签、审批和断点恢复。

## [v0.9.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.9.0) · 可视化调查剧本

编排、分支、试跑、版本和触发器。

## [v0.8.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.8.2) · 质量评估

回放、评测案例、模型比较。

## [v0.8.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.8.1) · 角色配置

自定义角色与专用模型。

## [v0.8.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.8.0) · 多 Agent 协同

调查分工、交叉复核与报告。

## [v0.7.2](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.7.2) · 关系图谱与交换

证据路径、STIX 导入导出和 TAXII 订阅。

## [v0.7.1](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.7.1) · 多源关联

DNS、终端和第三方情报适配。

## [v0.7.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.7.0) · 情报融合

数据源中心、多个 TDP 实例和本地情报。

## [v0.6.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.6.0) · 调查记忆

历史案例与知识库。

## [v0.5.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.5.0) · MCP Server

本地和私有部署的 MCP 接入。

## [v0.4.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.4.0) · 持续值守

定时复查、变化对照和通知。

## [v0.3.0](https://github.com/GuoyuanSen/tracelens/releases/tag/v0.3.0) · 自主调查

关联追查和 Local、Team 分发。
