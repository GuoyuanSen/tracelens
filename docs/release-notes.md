# TraceLens v3.1.0 · 角色化工作台与统一待办

接班后先看最需要处理的事项，选择记录核对依据，再从原业务页面继续办理。新增补证交接，保留原整改工单的期限和独立复核要求。

## 本版更新

- **角色化工作台**　按当前权限和任务推荐办公视角，允许在获授权的范围内切换。优先事项、计数和快捷入口联动。
- **统一待办**　合并当前账号可见的协作、审批、整改与风险复核事项，支持按范围、来源、编号、负责人和优先级定位。返回时保留列表上下文。
- **补证协作**　支持派发、接单、提交脱敏编号、核收和撤回。原工单和补证单独计时。核收编号不代表已完成复测。
- **桌面导航与搜索**　常驻工作台、运营概览、统一待办。按 ⌘ K 或 Ctrl K 搜索功能及十类业务记录，精确编号优先。支持分词与键盘操作，保留已有深链。
- **视觉与交互**　统一深浅主题、紧急程度、办理动作和详情层次。运营概览中的逾期工单建议直接打开超期列表。

[操作指南](https://github.com/GuoyuanSen/tracelens/blob/v3.1.0/docs/workbench.md) · [统一待办](https://github.com/GuoyuanSen/tracelens/blob/v3.1.0/docs/inbox-usage.md) · [补证权限](https://github.com/GuoyuanSen/tracelens/blob/v3.1.0/docs/handoffs.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.0.0...v3.1.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。三款安装包均内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 尚未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前停写、停调度并备份私有与共享协作数据。保留原数据目录、应用标识和 MCP 配置。SQLite 自动创建补证表。PostgreSQL 先执行 v3.1.0 初始化任务再部署同版 Web 和 Worker。请在演练工作区核实待办范围和账号权限后再恢复调度。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.1.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.1.0/docs/deployment.md) · [后续规划](https://github.com/GuoyuanSen/tracelens/blob/v3.1.0/docs/roadmap.md)
