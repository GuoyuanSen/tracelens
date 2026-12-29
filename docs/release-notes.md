# TraceLens v2.4.0 · 身份风险与权限治理

从现有成员目录开展权限复核，核对谁有资格调查、审批或自动化，追踪授权依据和下一次复核时间。治理记录不会直接改写 IAM 权限。

- 按当前授权范围核对账号、实际能力和协作角色，标出高权限和职责冲突。
- 登记授权依据、复核人和期限，角色变化后自动要求重新确认。
- 敏感标识仅在授权工作区展示，权限治理报告采用脱敏汇总。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.4.0/docs/access.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.4.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.4.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.4.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。历史权限原样保留。团队成员目录仍遵守原有管理员边界。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
