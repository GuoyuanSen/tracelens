# TraceLens v5.0.0 · 企业安全运营与风险治理

本版把整改验收、证据交接、AI 辅助复核和组织试点放到同一条业务路径。v4.0.0 之后的九个开发阶段均在本地验收，全部功能随本版一次交付。

## 试用入口

打开「运营分析 → 运营验收」，使用内置案例核对“复测缺证”和“确认复发”。从「工作台 → 统一待办」选一张已有记录，可继续到原工单核查证据。没有真实数据或外部模型也可体验合成演练。

## 主要变化

- 重排六个业务入口，聚焦同一办理对象。可保存经确认的证据关系，撤回后停止引用。
- 区分直接整改、事件处置与风险例外。优先展示风险结论、首个断点及下一步，证据完整度单列。
- 支持企业数据增量预览、隔离重试、跨团队交接、单次授权的离线投递和回执核验。
- 对比报告变化、准备复核草稿，核查成对样本与策略准入，按授权汇总组织治理成效。
- 新增交付检查、试点工具及脱敏导出。真实客户试点、企业签名与生产接收端需要独立验证。

[5.0 说明](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/README.md) · [场景验收](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/policies.md) · [企业接入](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/feeds.md) · [四周试点](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/pilots.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v4.0.0...v5.0.0)

## 安装与升级

Windows 选择 x64 安装程序。Apple 芯片 Mac 选择 arm64，Intel Mac 选择 x64。三款桌面安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 面向私有部署。压缩包内含交付清单和独立检查工具。Windows 未使用正式发行证书，macOS 为临时签名且未经 Apple 公证。

升级前暂停写入与调度，备份个人和共享协作数据，保留原目录与 MCP 标识。PostgreSQL 先用本版初始化任务完成建表，再升级同一版本的 Web 和 Worker。请先在隔离副本验证升级、身份权限和回退。

本次验证仅覆盖工程验收与隔离演练。未接入客户生产系统，未真实投递外部评论、调用生产模型或核实组织采购意愿。

[交付检查](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/delivery.md) · [升级与回退](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/upgrade-v3.md) · [签名说明](https://github.com/GuoyuanSen/tracelens/blob/v5.0.0/docs/signing-guide.md)
