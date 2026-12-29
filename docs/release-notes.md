# TraceLens v2.2.2 · 灰度变更、回退记录与效果评估

在集成中心读取到变更结果之后，团队可对照业务验收要求判断是否继续下一批。实际部署与回退由企业变更平台办理。

- 基于已有工单与关联的外部记录生成分批观察计划，从一项试点开始，逐批核对真实回执。
- 业务健康异常或执行结果失败时停批，记录人工回退核对依据。旧回执和缺失证据不能放行。
- 新增观察指标、历史记录和脱敏 Markdown 报告。观察不会改写原始工单或触发外部操作。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.2.2/docs/changes.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.2.2/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.2.2/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.2.2 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。新建变更观察表 inc_changes，旧模拟记录不会被当作真实回执。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
