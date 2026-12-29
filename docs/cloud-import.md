# 云资源与容器快照导入

只提交组织自有、已经采集的清单和策略结果。导入器只解析提交的文本，不连接云账号、集群或文件地址。提交前请移除凭据、访问链接、配置文件和无关列。解析器会拒绝非清单字段及可识别的令牌、私钥和密码等内容，无法判断任意一段普通文本是否是密码。

## 可直接导入的样例

以下两种格式表示相同的两条合成记录。请在隔离的测试工作区选择一种，复制整个代码块的内容，预览并核对后再确认导入。样例保留了历史观测时间，显示过期符合预期。演练来源可直接载入五条名称带有“演练”的合成记录。

### CSV

```csv
kind,provider,account,region,cluster,namespace,resource_id,name,owner,public,encrypted,privileged,policy,observed
cloud,example,0012,east-1,,,store-01,"合成存储, 甲",数据组,true,false,false,fail,1700000000
container,example,0012,east-1,lab-01,orders,job-07,合成任务,,false,,true,unknown,1700000120
```

### JSON

```json
[
  {
    "kind": "cloud", "provider": "example", "account": "0012", "region": "east-1",
    "resource_id": "store-01", "name": "合成存储, 甲", "owner": "数据组",
    "public": true, "encrypted": false, "privileged": false,
    "policy": "fail", "observed": 1700000000
  },
  {
    "kind": "container", "provider": "example", "account": "0012", "region": "east-1",
    "cluster": "lab-01", "namespace": "orders", "resource_id": "job-07", "name": "合成任务",
    "public": false, "encrypted": null, "privileged": true,
    "policy": "unknown", "observed": 1700000120
  }
]
```

## 字段与限制

使用 UTF-8，可带一个文件头 BOM。解析器每次接收 1 至 2,000 条记录，原文最多 1 MiB。提交时还需为请求中的其他字段和转义字符留出空间。CSV 第一行是表头，使用英文逗号分隔，各行列数必须一致。含逗号或双引号的值用双引号包围，内部的双引号写两次。JSON 顶层须为对象数组。

| 字段 | 填写规则 |
| --- | --- |
| `kind` | 必填。云资源填 `cloud`，容器填 `container`。 |
| `provider`、`account`、`region` | 必填。供应商、账号标识、区域分别最多 64、128、64 字。账号用字符串以保留前导零。 |
| `resource_id` | 必填。来源系统提供的稳定资源标识，最多 512 字。不能用 IP 地址或未知占位值代替。 |
| `cluster`、`namespace` | 容器必填，各最多 128 字。云资源省略或留空。 |
| `observed` | 必填。原始观测时间，使用 1 至 10 位正整数 Unix 秒。JSON 用整数，CSV 填十进制数字，首位不能为零。不能晚于服务器当前时间，请勿用导入时间或毫秒数代替。 |
| `name`、`owner` | 可选。显示名称最多 256 字，原始归属人最多 128 字。缺失时留空。 |
| `public`、`encrypted`、`privileged` | 分别表示允许公开访问、已加密、具有特权。已知时用 `true` 或 `false`，JSON 使用布尔值。未知时 JSON 填 `null`，CSV 留空，也可省略字段。未知值不会转为 `false`。 |
| `policy` | 已有策略结果，填 `pass`、`fail` 或 `unknown`。省略或 CSV 留空时记为 `unknown`。 |

文本须为可打印的单行字符串。标识、名称和归属人会去掉首尾空格。身份标识区分大小写，使用字母、数字、下划线、空格或 `. : / @ + -`，至少包含一个字母或数字。字段名和枚举值按表中小写拼写填写。重复表头、重复 JSON 键、未知字段、无效值或重复资源都会使整批导入失败。

## 资源身份与复核依据

同一工作区内，云资源按 `kind`、`provider`、`account`、`region` 和 `resource_id` 区分，容器再加 `cluster` 和 `namespace`。一次快照中每个身份只提交一条记录，即使观测时间不同也不能重复。跨批次更新请提供新的实际观测时间。

系统按上述身份生成 32 位十六进制 `id`，按完整的标准化记录生成 64 位十六进制 `basis`。同一资源改名、变更归属、策略结果或观测时间，都会改变复核依据，保留原有资源标识。两种格式中含义相同的记录生成相同的标识和依据。请勿自行传入 `id`、`basis`、修订号或复核结果。
