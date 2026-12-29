# TraceLens v2.5.0 · 云与容器安全治理

把云资源和容器清单放到同一个复核视图，核对已有策略结果与责任归属。只处理主动提供的离线快照，不访问云账号或集群。

- 预览并导入已有云资源、容器工作负载和策略结果，按账号、区域、集群及命名空间区分同名对象。
- 对照已提供的配置和风险标记整理核对顺序，未提供的字段保持未知。
- 记录责任人、复核意见和证据变化，输出脱敏治理报告。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.5.0/docs/cloud.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.5.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.5.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.5.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
