# TraceLens v3.7.0 · AI 研判质量与人工纠正

在同一批证据上对比两份研判，核对每条引用、遗漏与误判，保留原始输出和人工纠正记录。

## 本版更新

- 从已有记录或授权样本对齐案例和轮次。存档前核对配对数、版本和缺失项。
- 标出无效引用、反证引用错误、误判和漏项，允许人工复核与纠正。保留原始结论、修订和审核依据。
- 按批次查看结果和统计口径。重放只用已有材料，不调用外部模型，不修改原调查结果。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v3.7.0/docs/grading.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v3.7.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.6.0...v3.7.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

升级前请暂停写入和调度，备份个人与共享协作数据。保留原数据目录、应用标识和 MCP 配置。PostgreSQL 部署先使用本版 initialize 任务，再部署相同版本的 Web 和 Worker。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v3.7.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v3.7.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v3.7.0/docs/roadmap.md)
