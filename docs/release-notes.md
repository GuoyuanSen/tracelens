# TraceLens v2.7.0 · 跨平台事件关联

将工作区已有的多来源事件放在同一条时间线上核对。仅有时间接近、同一 IP 或来源标签相同时不推断为同一事件。

- 按资产身份、已有指标和时间顺序归并多平台证据，展示匹配与冲突原因。
- 对候选关联进行人工确认、排除或重开，证据变化后重新核对。
- 保留原始事件标识的授权内回链和去敏汇总，明确区分线索与人工结论。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.7.0/docs/correlations.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.7.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.7.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.7.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
