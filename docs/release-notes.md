# TraceLens v3.5.0 · 企业工单协同与结果回收

从整改工单跟踪企业工单、催办和升级，回收结果后仍需独立复测。

## 本版更新

- 关联原有企业集成记录或生成可交付的脱敏交换文件，按期限查看待跟进的工单。
- 通过站内通知催办和升级，记录经办人、操作时间与处理结果。
- 支持从已有集成及人工回执回收结果，检查重复、版本冲突及撤销状态。外部平台完成不等于本地关单。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.5.0/docs/tickets.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.5.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.4.0...v3.5.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.5.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.5.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.5.0/docs/roadmap.md)
