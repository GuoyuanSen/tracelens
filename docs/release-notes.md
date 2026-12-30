# TraceLens v3.1.2 · 表格视图、批量预览与通知中心

把档案和工单列表调整为个人常用视图，批量修改前核对差异，提交后逐条查看结果。

## 本版更新

- 调查档案和整改工单可选列、排列、固定列与操作区。个人视图按账号、角色、数据来源和租户隔离。
- 最多选择 100 份档案预览状态变更，显示将跳过的项目和原因。提交后区分更新、跳过、失败和待复核。
- 从顶部铃铛打开通知中心，按已读状态和类型筛选，查看原任务后返回，或只标记选中通知。
- 升级前请备份保存视图。旧视图中的搜索词会被清除，Team 旧视图因缺少创建时的角色信息需按当前身份重新保存。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.1.2/docs/saved-views.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.1.2/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.1.1...v3.1.2)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.1.2/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.1.2/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.1.2/docs/roadmap.md)
