# TraceLens v3.8.0 · 风险趋势与治理成效

对照六个等长期间的治理数据，从统计结果回查原工单，并区分已确认复发和证据不足。

## 本版更新

- 按 7、30 或 90 天周期查看趋势，核对样本、分母、对照期间和排除项，支持按资产追溯。
- 满观察期、有跟踪证据和尚未结束复核的工单分别统计。保留复发原因核对与修订记录。
- 导出前复核当前工作区、权限及数据版本。报告使用脱敏统计，个人数据不代表组织整体成效。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.8.0/docs/outcomes.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.8.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.7.0...v3.8.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.8.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.8.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.8.0/docs/roadmap.md)
