# 集成中心的私有连接配置

管理员在服务端授权指定账号按编号读取组织已有的工单和构建结果，或导入已有回执。用户在集成中心选择配置、填写编号并确认绑定。配置列表只展示标识、名称、类型和启用状态。集成中心不会创建外部工单、触发构建、下载或部署补丁，也不会凭外部成功状态关闭整改工单。

**首次体验可直接进入合成演练。** 演练不读取集成配置文件，不访问外部服务。可选配置为 `demo-jira`、`demo-servicenow`、`demo-webhook`、`demo-gitlab`、`demo-jenkins` 和 `demo-patch`。编号示例见[外部工单与通用回执](integration-tickets.md)和[构建与补丁回执](integration-builds.md)。

## 分配权限

1. 为每个只读连接在目标平台准备专用凭据。限制到获批的项目、表或 Job，仅开放读取目标记录所需的权限。核对目标主机、端口、安装路径和证书。只允许应用服务访问获批目标。
2. 在源码库和静态资源目录之外创建私有 UTF-8 JSON 文件。将服务进程的 `TRACELENS_INTEGRATIONS_FILE` 设为该文件的绝对路径，例如 `/run/secrets/tracelens-integrations.json`。容器内使用只读挂载和容器内路径。多节点部署须对每个节点提供一致的文件。
3. 文件应为普通文件。Unix 系统使用 `0400` 或 `0600`，仅服务账号可读，组和其他用户均不得有权限。支持拒绝符号链接的系统上须指定文件本身。Windows 请用文件访问控制列表限制读取。仅管理员可更新文件及其目录，避免把凭据放进环境变量、浏览器、日志、工单或版本库。
4. 逐条核对下表的三个字段，三者必须同时精确匹配。只为获批的配置设置 `"enabled": true`。设置或更改环境变量后重启对应服务，单纯更新文件内容时，下次列出或解析配置就会重新读取。未设置文件路径时，真实模式的配置列表为空。

| 工作区 | `tenant` | `account` | `scope` |
| --- | --- | --- | --- |
| Local | `local` | `local` | 当前 TDP 的 HTTPS 根地址 |
| 单租户 Team | `team` | 当前登录账号，如 `alice` | 该账号当前选中的 TDP 根地址 |
| 多租户 Team | 实际租户标识，如 `east` 或 `default` | 该租户内的登录账号 | 该账号当前选中的 TDP 根地址 |

`scope` 保留端口，不含末尾的斜杠，不支持通配符。它标识本地记录的来源。对外读取记录的服务地址另填在 `base_url`。不同账号、租户或来源需要分别授权。离线模式、未选择真实来源、来源停用或配置停用时，真实配置不能用于读取或导入。

## 私有文件示例

以下域名、令牌、账号和项目均为假值，六条配置均已停用。仅保留需要的条目，替换授权范围和凭据后再启用。

```json
{
  "profiles": [
    {
      "id": "ops-jira", "name": "运维工单", "kind": "jira", "enabled": false,
      "tenant": "local", "account": "local", "scope": "https://source.example.invalid",
      "base_url": "https://jira.example.invalid", "project": "OPS",
      "headers": {"Authorization": "Basic ZmFrZTpmYWtl"}
    },
    {
      "id": "changes", "name": "变更单", "kind": "servicenow", "enabled": false,
      "tenant": "local", "account": "local", "scope": "https://source.example.invalid",
      "base_url": "https://itsm.example.invalid", "project": "change_request",
      "headers": {"Authorization": "Bearer fake-itsm-token"}
    },
    {
      "id": "ci-pipeline", "name": "项目流水线", "kind": "gitlab", "enabled": false,
      "tenant": "local", "account": "local", "scope": "https://source.example.invalid",
      "base_url": "https://git.example.invalid", "project": 7,
      "headers": {"PRIVATE-TOKEN": "fake-gitlab-token"}
    },
    {
      "id": "ci-build", "name": "发布构建", "kind": "jenkins", "enabled": false,
      "tenant": "local", "account": "local", "scope": "https://source.example.invalid",
      "base_url": "https://ci.example.invalid/jenkins", "project": "release-1",
      "headers": {"Authorization": "Basic ZmFrZTpmYWtl"}
    },
    {
      "id": "events", "name": "通用回执", "kind": "webhook", "enabled": false,
      "tenant": "local", "account": "local", "scope": "https://source.example.invalid"
    },
    {
      "id": "patch-status", "name": "补丁回执", "kind": "patch", "enabled": false,
      "tenant": "local", "account": "local", "scope": "https://source.example.invalid"
    }
  ]
}
```

## 只读接口和配置约束

| 类型和官方参考 | `project` 的取值 | 允许读取的单条记录 |
| --- | --- | --- |
| [Jira Cloud](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-issueidorkey-get) | 2 至 20 位大写字母、数字或下划线，以大写字母开头 | 对应项目的一张工单，如 `OPS-42` |
| [ServiceNow Table API](https://www.servicenow.com/docs/r/yokohama/api-reference/rest-apis/c_TableAPI.html) | `change_request` 或 `incident` | 对应表中由 32 位小写十六进制 `sys_id` 指定的一条记录 |
| [GitLab Pipelines API](https://docs.gitlab.com/api/pipelines/) | 1 至 19 位的正整数项目 ID，可写为数字或十进制字符串，无前导零 | 指定项目的流水线 ID |
| [Jenkins Remote Access API](https://www.jenkins.io/doc/book/using/remote-access-api/) | 单个 Job 名，1 至 128 位英文字母、数字、点、下划线或连字符，以字母或数字开头 | 该 Job 的一次构建编号 |
| `webhook` 和 `patch` | 省略此字段，同时省略 `base_url`、`headers` | 仅允许已鉴权用户导入已有回执，无外部请求或匿名回调入口 |

- 文件最大 256 KiB，顶层只允许 `profiles` 数组，最多 256 条。字段名区分大小写。拒绝未知字段、重复的 JSON 键和同一租户、账号、来源下的重复标识。任一条目不合法时整份文件拒绝加载。
- `id` 为 1 至 32 位英文字母、数字、下划线或连字符，以字母或数字开头，保留 `demo-` 前缀。`name` 为 1 至 48 位常用汉字、英文字母、数字、空格、间隔号、圆括号、下划线或连字符，首尾无空格。两个字段均对用户可见，请勿填写地址或敏感信息。
- 只读连接的 `base_url` 必须使用 HTTPS，可含端口和固定安装路径。不要填记录地址、用户名、密码、查询串、片段、相对路径段或百分号编码。Jenkins 的地址须与构建记录中的服务根地址一致。内部 CA 可通过固定的 `TRACELENS_CA_FILE` 指定。
- `headers` 只允许一个认证头。使用 `Authorization` 的 `Basic` 或 `Bearer` 值，GitLab 还可使用 `PRIVATE-TOKEN`。直接写入获批的认证值，不支持按配置读取主机环境变量或展开占位符。
- 服务端只发送固定相对路径的 HTTPS GET，请求前重新核对当前授权。校验证书和主机名，不跟随重定向。连接和单次阻塞操作超时为 8 秒，分块读取时检查 12 秒期限。只接收 HTTP 200、未压缩、最大 1 MiB 的 UTF-8 JSON 对象。

## 停用和轮换

维护前可先暂停对应绑定。停用连接时将 `enabled` 改为 `false`，也可删除整条配置。更新文件时建议在受限目录中准备新文件并原子替换，确认各节点读取到新版本。已经发出的请求无法撤回。

变更凭据、名称、地址或项目后，原绑定的配置指纹会失效。请给新配置分配新 `id`，核对授权后重新绑定。若提示配置不可用，先检查文件路径、读权限、JSON 格式和必填字段。若列表为空，核对当前账号、租户和来源。若读取失败，核对只读权限、证书、安装路径和记录编号。排查时不要粘贴私有文件或原始响应。
