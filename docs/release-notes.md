# TraceLens v2.3.0 · AI 资产安全治理

从资产与风险打开资产治理，查看哪些资产需要最先核对，以及判断依据。只使用已有记录，缺少观测的资产单列为待核实。

- 按稳定资产标识汇总报告、关联事件、超期整改与复发记录，单独列出身份冲突。
- 从优先级追溯判断依据和材料缺口，登记业务责任人和复核期限。
- 证据变化时提示重新复核，保留历史，可导出脱敏报告。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.3.0/docs/assets.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.3.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.3.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.3.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。历史台账继续保留，首次进入资产治理时按当前工作区已有记录汇总。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
