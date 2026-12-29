# TraceLens v2.8.0 · 安全运营 Agent 编排与管理

把已有调查证据交给多个本地分析角色依次核对。仅处理授权工作区内已有快照，不主动取证、不调用外部模型或执行变更。

- 选择工作区已有的调查快照和分析角色，复用模板或调整执行次序。
- 固定引用依据，记录每个 Agent 的输入范围、分析结果和证据缺口，支持暂停、继续与取消。
- 最后由独立复核角色检查依据；报告可脱敏导出，保留逐步回放。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.8.0/docs/orchestration.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.8.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.8.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.8.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
