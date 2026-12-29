# PostgreSQL 企业部署与租户管理

TraceLens v1.1.1 支持一套应用服务多个组织。建议先在隔离网络中演练登录、权限和回退。**已有 Team 用户请直接阅读[停服迁移](#停服迁移)**，避免误建新的数据卷。

| 运行方式 | 存储 | 使用场景 |
| --- | --- | --- |
| Local 桌面版或源码包 | 本机 SQLite | 个人调查、离线演练，免登录 |
| 标准 Team | SQLite 和个人配置文件 | 一个组织，在同一内网分派与审批任务 |
| 企业 Team | PostgreSQL 17 | 多个租户共用一套应用，各自管理成员、连接、调查和协作 |

本页说明 PostgreSQL 单实例部署。单实例的会话保存在内存，重启后需重新登录。需要跨节点会话和调查接管时请按[集群部署指南](cluster.md)启动。两种部署都需自行管理数据库备份、灾备和磁盘加密。

![租户管理中心，显示租户状态、管理员、资源使用与操作记录](tenants-v1.1.1.png)

## 套餐和服务期限

v1.3.0 可由平台管理员在[运营中心](saas.md)分配套餐、试用、转正和续期。旧租户默认保留手动配额，已经使用套餐的租户通过订阅变更调整上限。租户管理员可以在企业管理中查看本租户当月用量。

## 新建企业部署

在 Team ZIP 解压目录或完整源码目录执行。准备 Docker Compose v2、Bash 和 OpenSSL。先在测试主机上使用回环地址。Windows 可使用 WSL。

1. 仅在新目录执行 `cp deploy/team.env.example .env`。按[内网部署指南](deployment.md)配置访问地址和证书。在 `.env` 中填写 `TEAM_PLATFORM_ADMINS=ops`。该账号专管平台，不得与普通租户成员共用。首次体验可保留 `TEAM_AUTH_MODE=local`。
2. 创建平台管理员、租户管理员和一位普通用户。脚本交互输入口令，避免使用真实客户名称做测试。
3. 生成数据库密钥。`deploy/secrets` 只允许部署用户进入。Compose 将必要文件以只读方式单独挂入容器。不要上传该目录、`deploy/users` 或 `.env`。部署主机使用不支持 Unix 文件权限的文件系统时，请改用受控的密钥管理系统。

```bash
bash deploy/add-user.sh ops
bash deploy/add-user.sh alice
bash deploy/add-user.sh bob
sh deploy/setup-postgres.sh
docker compose -f compose.yaml -f compose.postgres.yaml up -d --build --wait
docker compose -f compose.yaml -f compose.postgres.yaml cp gateway:/data/caddy/pki/authorities/local/root.crt ./deploy/root.crt
```

按[证书说明](deployment.md)核对并信任内部 CA。打开 [https://localhost:8443](https://localhost:8443)。后续启动、更新和停服保持相同 Compose 项目名，并始终同时指定两个 Compose 文件。

- **平台管理员 ops** 登录后进入租户管理中心。创建“华东公司”，标识填 `east`，指定 `alice` 为管理员。可再新建 `south` 并将同一账号加入。标识是稳定键，要求 2–32 位小写字母、数字或连字符，以字母开头。`platform` 为系统保留值，`default` 用于旧版迁移及旧 MCP 路由。
- **租户管理员 alice** 在登录时填写 `east`，进入 **系统管理 → 企业管理 → 组织与成员**。添加已登记的网关账号 `bob`，默认只读。按需调整功能角色、分组和协作职责。新增网关账号后先重建网关，命令为 `docker compose -f compose.yaml -f compose.postgres.yaml up -d --force-recreate gateway`。
- **跨租户成员** 点顶栏租户名切换。切换会更换会话与防跨站令牌，重载页面并清空当前页的调查和搜索状态。请先保存未提交内容。其他标签页中的旧请求将被拒绝。支持本地账号的授权租户切换。企业登录显示相同签发方和主体已认证且授权仍有效的租户，切换时重新走目标租户的企业登录。首次进入或授权过期时，在登录页填写目标标识。
- **平台管理** 可以调整显示名称、配额、停用或恢复租户，将管理员职责移交给已有成员。移交会替换管理员名单并撤销该租户的浏览器会话与旧 MCP 授权。原管理员保留原有个人功能角色及其他协作职责，需要时另行停用。平台管理界面无业务数据读取接口。平台管理员能任命租户管理员，应按高权限角色保护。

## 配额与停用

成员上限按租户内已启用的身份记录计数。离职成员请先在企业管理中停用，再从身份源移除。并行调查上限按有效调查执行租约计算，每个个人工作区仍只能同时持有一个执行租约。一个协同任务内部的多个分析角色共用一次租约。等待人工审批时释放租约，恢复时重新领取。

存储配额以 MiB 计，按受计量业务行的 PostgreSQL JSON 表示字节估算，包含档案、配置、协作、知识、执行记录等。使用量与数据写入一同提交或回滚。身份权限表、成员目录、身份与 MCP 审计、租约和平台元数据单独保留。计量不包含物理索引、WAL、数据库空闲空间或备份，不能代替磁盘监控。超限时增长写入会失败，管理员应提前扩容。

停用租户会关闭会话、递增成员授权版本、停止新任务调度并拒绝新访问。已发送的外部请求无法撤回。恢复后重新认证并按需重新签发令牌。平台不直接提供删除租户或清空数据的按钮。

## 连接与企业身份

所有租户共用部署端的一套 OIDC 提供方、HTTPS 回调和认证模式。使用 **企业登录** 前请阅读[身份提供方配置](identity.md)。本地密码入口在 `oidc` 模式下仅允许明确登记的应急管理员。切换到强制登录前，核对平台和每个租户的管理员都能通过有效的企业绑定或应急账号登录。

`deploy/secrets/tenants.json` 按稳定标识配置。例如下列内容使用保留域名和占位身份，请替换为真实获准的目标。只允许管理员修改，更新后重建应用容器。脚本生成的文件只读，建议在受限目录生成新文件后原子替换。

```json
{
  "east": {
    "tdp_url": "https://tdp.east.example.org",
    "tdp_urls": ["https://branch.east.example.org"],
    "ai_url": "https://model.east.example.org/v1",
    "TEAM_AI_URLS": ["https://model.east.example.org/v1"],
    "TEAM_AI_INTERNAL_URLS": [],
    "TRACELENS_TAXII_ROOTS": [],
    "TRACELENS_FEEDS": {},
    "cloud_allowed": false,
    "hooks": {},
    "groups": {
      "SOC-East": {"roles": ["analyst"], "profile": "operator", "unit": "终端分析"}
    },
    "bindings": {"replace-with-verified-subject": "alice"}
  },
  "south": {"groups": {"SOC-South": {"roles": ["reviewer"], "profile": "read"}}},
  "platform": {"bindings": {"replace-with-platform-subject": "ops"}}
}
```

- `default` 沿用原有部署中的默认连接、渠道、组映射及显式绑定。其他租户独立配置，其连接和组规则默认留空。管理员设置可用目标，成员在当前租户的工作区录入自己的凭据。按需用 `TEAM_VIRUSTOTAL_ENABLED`、`TEAM_ABUSEIPDB_ENABLED` 字符串 `"1"` 启用第三方情报。
- 企业绑定优先于组映射。绑定目标需要在对应租户的成员目录和网关清单中。首次登录前核验应用专属 `sub`。平台仅允许部署端列出的平台管理员。不要在业务租户组中授权平台运维身份。
- 新 MCP 客户端使用当前工作区提供的 `https://站点/t/east/mcp` 等专用地址。令牌在原租户和个人工作区内查验。`/mcp` 仅兼容 `default`，切换浏览器租户不会改变外部 MCP 客户端的目标或令牌。

## 停服迁移

适用于 v1.1.0 的标准 Team。建议先在隔离网络中用完整副本演练。导入前不要启动新应用。保持原 Compose 项目名、原卷和原网关用户。不同目录启动时使用原 `COMPOSE_PROJECT_NAME` 或 `-p` 项目参数。

1. 等待调查完成，停止写入及网关，按[备份指南](backup.md)备份完整工作区、证书、`.env`、`deploy/users` 和原版部署文件。保留 `/data/accounts/.review.sqlite3` 隐藏文件。SQLite 必须已关闭且没有遗留 WAL 或事务日志。不要直接删除日志文件。
2. 替换为新 Team 包，保留自有配置。准备全新专用平台管理员 `ops`，不要复用旧账号。保留至少一名实际存在的 `TEAM_REVIEW_ADMINS` 作为迁移后默认租户管理员。`TEAM_PLATFORM_ADMINS` 与原有账号完全分开。
3. 生成密钥和仅含账号名的原成员清单。下列命令使用 Bash。原账号文件仍按网关格式保存，不要把口令哈希挂给应用。

```bash
set -e
bash deploy/add-user.sh ops
sh deploy/setup-postgres.sh
awk 'NF == 2 {print $1}' deploy/users > deploy/secrets/roster
chmod 444 deploy/secrets/roster
compose=(docker compose -f compose.yaml -f compose.postgres.yaml)
"${compose[@]}" build app initialize
"${compose[@]}" up -d --wait db
"${compose[@]}" run --rm --no-deps initialize
for step in preflight import verify; do
  "${compose[@]}" run --rm --no-deps -v "$PWD/deploy/secrets/roster:/migration-users:ro" app \
    python -m tracelens.migrate "$step" --roster /migration-users
done
```

4. 三次报告中的工作区数、表数、记录数与内容摘要需一致。预检读取 SQLite 结构和完整性。导入使用一个 PostgreSQL 事务写入默认租户，核对逐表内容、账号清单和等待审批的关联，遇到异常整体回滚。已存在 `default` 时拒绝覆盖。默认导入限额为 1,000 名成员、10,240 MiB、16 个并行调查，可用 `--seats`、`--storage`、`--agents` 调整。旧 FTS5 辅助表不复制，PostgreSQL 保留快照、特征、词项和子串检索。
5. **在恢复业务写入之前**运行 `verify`。确认通过后使用 `docker compose -f compose.yaml -f compose.postgres.yaml up -d --build --wait`。检查默认租户的历史档案、模型和数据源、待审批任务、MCP 凭据与值守计划，再逐步开放外部访问。启用后新增的登录记录及任务会改变摘要。

失败时保留原文件和备份。切换写入前可停掉新应用，恢复旧部署文件、原卷和配置。切换后若已有业务写入，直接回退会丢失这些变更。请先停服备份 PostgreSQL，完成变更核对与补录方案。当前没有数据库双写或自动反向同步。

## 运维与安全边界

数据库默认仅在 Compose 内部网络监听。初始化任务创建独立的 `tl_runtime` 账号和表，应用不挂载数据库所有者密钥。启动检查角色及强制行级安全策略。运行进程和数据库管理员仍属于可信边界。不要向租户或外部客户端提供数据库凭据。跨主机连接需单独配置网络控制和受信 TLS。

部署后按组织要求对 PostgreSQL 做一致性备份及恢复演练，保留角色、所有权、策略、序列、网关和外部密钥。`scripts/workspace_backup.py` 仅处理原 SQLite 工作区。备份新系统时应完整保留 `postgres_data` 和 `deploy/secrets`，另行保存证书及业务配置。不要在数据库运行时直接拷贝数据目录。部署密钥脚本不会轮换现有数据库密码。
