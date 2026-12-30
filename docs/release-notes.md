# TraceLens v3.2.0 · 全局 AI 调查助手

在当前待办、工单、漏洞、事件或协作任务中直接提问，查看引用、反证、证据缺口与下一步预览。

## 本版更新

- 顶栏和对象预览提供调查助手入口，支持切换对象、追问和跳转原始证据，保留原事件调查助手。
- 本地规则核对当前轮次的回执、办理人和复测结果。跨模块查阅不会改写工单或触发处置。
- 可选模型复核先展示脱敏内容和发送范围。每次发送单独确认，复核建议必须引用已提供的选项和依据，失效授权或来源变更后放弃结果。
- 演练和离线场景只使用本地判断。模型测试采用模拟响应，不包含生产数据。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.2.0/docs/context_ai.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.2.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.1.2...v3.2.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.2.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.2.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.2.0/docs/roadmap.md)
