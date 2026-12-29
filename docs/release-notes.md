# TraceLens v3.0.0 · 威胁透镜｜AI 驱动的企业安全运营与风险治理平台

从运营概览开始一天的值守。先看当前授权工作区里哪些事项值得优先处理，再打开原始记录核对依据。工作台继续保留个人待办、常用入口和最近访问。

## 3.0 带来了什么

- **统一运营概览**　集中查看调查、治理与运营事项，从指标和优先动作进入相关页面。数据不足时明确提示，演练数据与真实来源分开。
- **调查与复核**　把网络、DNS 和端点等已有证据放到同一条时间线，按快照编排本地分析角色，保留引用和人工判断。
- **风险治理**　汇总资产风险，复核成员权限和云资源清单，把高优先级事项关联到整改工单。按时限处理例外，核实复发。
- **整改与效果**　先演练批次，再结合已有外部工单和变更结果观察试点。实际部署与回退仍由授权人员办理，模拟和外部成功回执都不能代替复测。
- **运行与交付**　统一首页、登录页、安装入口与使用手册。运行诊断会标出待核对事项，支持导出脱敏摘要。

[从运营概览开始](https://github.com/GuoyuanSen/tracelens/blob/v3.0.0/docs/hub.md) · [产品指南](https://github.com/GuoyuanSen/tracelens/blob/v3.0.0/docs/product.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v2.9.0...v3.0.0)

## 选择下载文件

| 文件 | 适用场景 |
| --- | --- |
| Windows x64 Setup.exe | Windows 64 位桌面 |
| macOS arm64 DMG | Apple 芯片 Mac |
| macOS x64 DMG | Intel Mac |
| Local ZIP | 本地源码运行，Python 3.9 或更新版本 |
| Team ZIP | 团队私有部署，含 Compose 和集群部署资料 |

桌面安装包已内置运行环境。Windows 未使用发行证书签名，macOS 使用临时签名且未经 Apple 公证。下载后可核对下方 SHA-256。

## 升级前

停止写入、调度和 MCP 客户端，备份私有工作区、共享数据和配置。沿用原数据目录、桌面应用标识及 MCP 配置。SQLite 启动时初始化，PostgreSQL 先运行同版初始化任务，再更新全部 Web 与 Worker。

[选型说明](https://github.com/GuoyuanSen/tracelens/blob/v3.0.0/docs/edition-guide.md) · [升级与回退](https://github.com/GuoyuanSen/tracelens/blob/v3.0.0/docs/upgrade-v3.md)

TraceLens 为独立开发的非官方项目。请仅使用有权处理的记录。外部模型为可选能力。
