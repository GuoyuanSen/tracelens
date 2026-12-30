# TraceLens v4.0.0 · 可信 AI 安全运营平台

从调查依据、审批和处置回执追溯到复测与复发跟踪。缺少依据的环节会显示缺口及下一步。

## 第一次使用

打开「运营分析 → 运营验收」，选择「复测缺证」，再试「确认复发」。先检查断点和下一步，再打开可核对的证据。独立演练无需模型密钥，不写入业务记录。

[GitHub 仓库](https://github.com/GuoyuanSen/tracelens) · [最新正式版](https://github.com/GuoyuanSen/tracelens/releases/latest) · [4.0 使用说明](https://github.com/GuoyuanSen/tracelens/blob/v4.0.0/README.md)

## 本版更新

- 运营验收把调查、人工核查、审批、整改、回执、复测、关闭和复发跟踪串联起来，可回查源记录和导出脱敏清单。
- 全局调查助手支持引用核对、反证与缺口提示。AI 研判质量模块可重放相同样本并记录人工纠正。
- 整合 CMDB 责任映射、企业工单结果回收、受控团队知识共享和风险成效报告。
- 保留 TraceLens 仓库地址、数据目录、桌面应用标识和 MCP 配置。更新产品定位、入口说明、升级指南及分发检查。
- 本次验收使用合成案例和隔离数据库。实际部署的授权、运行规模及处置成效仍需在目标环境独立验证。

[本版指南](https://github.com/GuoyuanSen/tracelens/blob/v4.0.0/docs/journey.md) · [使用手册](https://github.com/GuoyuanSen/tracelens/blob/v4.0.0/docs/README.md) · [完整变更](https://github.com/GuoyuanSen/tracelens/compare/v3.9.0...v4.0.0)

## 安装与升级

Windows 选 x64 Setup.exe。Apple 芯片 Mac 选 arm64 DMG，Intel Mac 选 x64 DMG。安装包内置运行环境。Local ZIP 需要 Python 3.9+，Team ZIP 用于私有部署。Windows 未使用发行证书签名，macOS 为临时签名且未经 Apple 公证。

从 3.x 升级前先暂停写入和调度，备份所有个人工作区、协作库、配置与密钥。保留桌面应用标识、原数据目录和 MCP 配置。PostgreSQL 先用本版 initialize 任务完成初始化，再升级同版 Web 和 Worker。旧视图中的自由搜索词会移除，Team 中未绑定角色的旧视图需按当前权限重建。

[安装选型](https://github.com/GuoyuanSen/tracelens/blob/v4.0.0/docs/edition-guide.md) · [部署升级](https://github.com/GuoyuanSen/tracelens/blob/v4.0.0/docs/deployment.md) · [版本规划](https://github.com/GuoyuanSen/tracelens/blob/v4.0.0/docs/roadmap.md)
