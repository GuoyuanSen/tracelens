# TraceLens v3.9.0 · 交付加固、压测与备份恢复

用临时数据库验证并发请求、重启后写入、升级和回退。备份恢复前检查文件边界和数据库完整性。

## 本版更新

- 强化 SQLite 冷备份校验，限制解压容量、重复条目和覆盖风险。出错时保留原数据。
- 提供可复现的本机合成压测、冷备恢复和升级回退命令。结果包含样本规模、尾部耗时和持久化写入核对。
- 发布方可使用自有发行身份为桌面应用签名并检查分发条件。本版没有启用 Windows 发行签名，Mac 使用临时签名，未经 Apple 公证。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.9.0/docs/reliability.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.9.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.8.0...v3.9.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.9.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.9.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.9.0/docs/roadmap.md)
