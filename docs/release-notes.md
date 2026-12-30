# TraceLens v3.1.1 · 统一详情与跨模块返回

从待办打开整改工单，再核对关联漏洞，可以逐级返回，也可以直接回到原来的队列。

## 本版更新

- 修复 Local ZIP 在干净环境中缺少身份模块导致的启动错误，两个 ZIP 打包后均解压并独立启动检查。
- 工单、事件、漏洞与协作任务采用一致的详情层次。列表可快速查看，深入核对时打开完整详情。
- 从列表进入关联对象时保留本标签页的来源。浏览器后退、前进与站内返回分别恢复对应的访问路径。
- 返回待办后重新读取授权数据，恢复筛选、排序、选中项、滚动位置与键盘焦点。账号或授权范围变化后清除旧上下文。
- 工单详情对照整改前后的报告。快速查看不代替审批、复测或关单，实际操作保留原有校验。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.1.1/docs/detail-context.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.1.1/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.1.0...v3.1.1)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.1.1/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.1.1/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.1.1/docs/roadmap.md)
