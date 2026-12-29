# 关联外部工单与导入通用回执

在 **集成中心 → 新建绑定** 中，选择自己已发起的[整改工单](repairs.md)，再选择当前账号和数据来源下获准使用的配置。核对外部编号和目标工单后确认。绑定只补充外部进度，既不会创建或修改外部工单，也不会改变本地整改状态。**外部显示成功后，仍须独立复测和人工复核。**

## 先用合成数据演练

切换到合成演练，在漏洞管理中心载入示例数据，选择一条已确认受影响的记录发起整改。回到集成中心，分别用下表的配置和编号新建绑定。演练不会读取私有配置或访问外部平台。

| 演练配置 | 填写的外部编号 | 预期结果 |
| --- | --- | --- |
| Jira 工单 `demo-jira` | `OPS-42` | 进行中 |
| ServiceNow 变更 `demo-servicenow` | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | 待处理 |
| 通用回执 `demo-webhook` | `EV-42` | 回执留空时显示成功，版本为 `2.4.3` |

## 按编号读取一张工单

由管理员在私有配置中指定服务地址、只读权限和项目或表。用户只填写编号，不要粘贴工单链接或凭据。绑定后可手动同步，也可在绑定时选择每 15 分钟定时读取。

| 来源 | 编号及授权范围 | 请求的字段 |
| --- | --- | --- |
| Jira Cloud | 工单键必须属于配置的项目。项目键为 2 至 20 位大写英文字母、数字或下划线，以字母开头。连字符后的序号为 1 至 18 位正整数，无前导零 | `status`、`resolution`、`updated`，核对响应中的 `key` |
| ServiceNow | 仅限配置指定的 `incident` 或 `change_request` 表。填写 32 位小写十六进制 `sys_id`，不能用表单上的 `INC…` 或 `CHG…` 显示编号 | `sys_id`、`sys_class_name`、`state`、`sys_updated_on`，变更单另取 `close_code` |

[Jira Cloud 的 Get issue](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-issueidorkey-get) 可能按旧编号找到迁移后的工单。返回键与绑定不一致时，TraceLens 会拒绝更新。请先核实新项目的读取授权，再用新编号绑定。[ServiceNow Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html) 用表名和 `sys_id` 读取单条记录。返回编号不符、返回多条记录或返回的表名冲突时，均拒绝更新。

## 如何判读状态

- **Jira** 主要按[工作流状态类别](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-workflow-status-categories/)判断。`new`、`indeterminate`、`done` 分别对应待处理、进行中、已完成。明确取消、拒绝或失败的状态和解决结果优先。已完成但解决结果无法识别时显示未知。
- **ServiceNow 事件单** 按常用原始状态值映射。`1` 和 `3` 为待处理，`2` 为进行中，`6` 和 `7` 为已解决或关闭，`8` 为已取消。若实例自定义了[状态值](https://www.servicenow.com/docs/r/platform-administration/c_BPForStateFieldChoiceValues.html)，请先与管理员核对。
- **ServiceNow 变更单** 按[变更状态模型](https://www.servicenow.com/docs/r/it-service-management/change-management/state-model-activate-tasks.html)区分等待、实施和关闭。`-5` 至 `-2` 为待处理，`-1` 和 `0` 为进行中，`4` 为已取消。`3` 表示已关闭，仅在 `close_code` 为 `successful` 时显示成功，`unsuccessful` 显示失败。带问题完成、缺失关闭结果或其他无法判定的情况显示未知。

观测时间优先使用工单的更新时间，Jira 按时间偏移换算，ServiceNow 按 UTC 读取。缺少该字段时使用本次读取时间。时间格式错误或晚于当前时间会导致同步失败。列表只展示标准状态和固定中文摘要，不转录工单标题、评论、地址或原始错误信息。两种工单的版本栏留空。

## 导入已有 Webhook 回执

通过 TraceLens 登录和权限检查后，在绑定时粘贴或选择一条 JSON 回执。该入口不提供匿名回调地址，不向外发送通知，也不定时拉取。再次导入时从原绑定详情操作。下面是首次绑定用的合成示例。

```json
{
  "ref": "EV-42",
  "state": "running",
  "observed": 1704067200,
  "version": "2.4.3"
}
```

- `ref` 与绑定编号逐字一致。限 1 至 64 位英文字母、数字、下划线或连字符，以字母或数字开头。
- `state` 只接受 `pending`、`running`、`succeeded`、`failed`、`cancelled`、`unknown`。
- `observed` 为原回执的正整数 Unix 秒，不得晚于当前时间。更新状态或版本时须有更晚的真实观测记录。请勿改写旧时间来覆盖新记录。
- `version` 可省略或留空。支持 2 至 4 段用点分隔的数字，每段最多 6 位，可带小写前缀 `v`。无前缀且形似 IPv4 地址的四段数字会被拒绝，遇到这种情况请省略版本。

请移除其他字段、凭据和原始日志。导入时核对原件来源，应用权限检查无法证明提交的回执真实有效。
