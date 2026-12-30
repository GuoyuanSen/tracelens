# TraceLens v3.6.0 · 团队知识共享与独立评审

从个人条目或调查快照整理脱敏稿，指定另一名成员评审，明确谁能引用以及引用何时失效。

## 本版更新

- 个人工作区和团队共享稿独立存放。Local 可以保存和预览草稿，不会产生虚假的团队批准。
- Team 逐版指定审核人，作者不能审核自己的共享稿。按账号、租户、数据来源和适用范围限制检索。
- 引用前重查授权与当前版本。撤回、到期、依据失效或权限收回后，停止提供旧内容。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.6.0/docs/curation.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.6.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.5.0...v3.6.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.6.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.6.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.6.0/docs/roadmap.md)
