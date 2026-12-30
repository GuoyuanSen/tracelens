# TraceLens v3.3.0 · 数据源接入与同步质量

在接入向导预览日志，区分未接入、空结果、失败与陈旧数据。中断后从失败记录继续。

## 本版更新

- 数据源与同步质量入口展示当前来源、最近状态及处理范围，未授权和无数据分开提示。
- 支持 OneDNS、OneSEC 和 EDR 的本地日志批次，提交前检查输入、来源和预计写入范围。
- 保存已确认的处理进度，修正后从断点继续。按证据去重，保留迟到事件并统计陈旧情况。
- 恢复前核对已处理部分与留存证据，遇到冲突停止写入。主动连接和自动调度沿用原有授权。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.3.0/docs/quality.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.3.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.2.0...v3.3.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.3.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.3.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.3.0/docs/roadmap.md)
