# TraceLens v2.6.0 · 安全运营知识库

把单次调查的经验整理成可以追溯、定期复核的操作知识。原有历史案例检索继续保留。

- 将已授权的经验整理为有来源、适用条件与复核期限的知识条目。
- 草稿提交复核后发布，修改保留版本历史，过期、退役或未复核内容不进入有效检索。
- 支持中文关键词和标签检索，标出匹配依据，可回查引用的版本。

[使用指南](https://github.com/GuoyuanSen/tracelens/blob/v2.6.0/docs/runbooks.md) · [README](https://github.com/GuoyuanSen/tracelens/blob/v2.6.0/README.md) · [部署与升级](https://github.com/GuoyuanSen/tracelens/blob/v2.6.0/docs/deployment.md)

## 安装与升级

升级前停写、暂停调度并备份工作区和共享协作数据。保留数据目录和 MCP 配置。SQLite 首次启动自动初始化，PostgreSQL 请先运行 v2.6.0 初始化任务，再部署同版 Web 和 Worker。回退时请同步恢复应用和对应时间点的数据。

Windows 选择 x64 EXE。Mac M 系列选择 arm64 DMG，Intel 机型选择 x64 DMG。Windows 未使用发行证书签名，Mac 为临时签名，未经 Apple 公证。Local ZIP 需要 Python 3.9 或更新版本，Team ZIP 用于私有部署。
