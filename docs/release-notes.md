# TraceLens v3.4.0 · CMDB 与资产责任映射

导入组织、人员和资产目录，核对匹配依据后确认责任人。同一 IP 不会自动触发合并。

## 本版更新

- 导入 CMDB 快照前预览字段、增量和冲突。标识不足、重名或多个候选人时保留人工核对。
- 用当前资产编号和稳定标识定位原始证据，确认或撤销责任记录，跟踪变更原因和版本。
- 重复提交不重复计入，遇到新版本要求重新核对。责任映射不授予账号权限，也不直接改变工单。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.4.0/docs/ownership.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.4.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.3.0...v3.4.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.4.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.4.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.4.0/docs/roadmap.md)
