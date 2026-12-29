# TraceLens v2.2.1 · 企业平台接入与整改结果同步

从整改工单关联企业平台已有的变更结果。只读适配器不会触发外部流水线、安装补丁或替代人工验收。

- 集成中心支持关联 Jira、ServiceNow、GitLab CI 与 Jenkins 的已有记录，导入通用 Webhook 和补丁回执。
- 按授权手动或定时读取任务结果，保留同步时间、状态和历史，可暂停和恢复。
- 外部成功只作为核对依据，工单关闭仍需要独立复测与人工验收。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.2.1/docs/integrations.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.2.1/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.2.1/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.2.1 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。集成配置文件由部署方单独提供，按租户、账号和来源授权。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
