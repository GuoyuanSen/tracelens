# TraceLens v2.9.0 · 运行诊断、性能与桌面体验

从系统管理检查当前工作区状态，按提示回到具体模块处理。诊断不主动探测或写入业务系统。

- 增加只读运行诊断，区分已核实状态、需要处理和信息不足，支持脱敏导出。
- 优化治理台账查询和定时任务的故障隔离，保留账号、租户和来源边界。
- 整理桌面导航与入口，在不同宽度和双主题下验证工作区。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.9.0/docs/readiness.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.9.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.9.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.9.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。原有深链、个人配置和历史记录继续使用。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
