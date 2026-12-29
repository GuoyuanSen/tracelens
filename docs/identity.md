# Team 企业登录与权限管理

以下为单组织和各租户共用的身份规则。v1.1.1 支持[多租户企业部署](tenants.md)，平台管理员与租户管理员使用不同账号。桌面安装包与 Local ZIP 继续使用本机账号。团队管理员使用 [Team 私有部署包](deployment.md)，在 **系统管理 → 企业管理** 管理组织成员与登录。普通成员在 **系统管理 → 账号与安全** 查看并退出自己的会话。

![Team 混合登录页](login-v1.1.png)

平台管理员使用独立的[运营中心](saas.md)管理套餐、订阅与汇总用量。租户管理员只可查询本组织的订阅和额度。服务到期后旧会话和令牌失效。

## 从原有账号开始

1. 新部署先按[部署指南](deployment.md)创建本地账号。已有部署先停止服务并[备份](backup.md)整个工作区、网关、证书和环境配置。保留部署目录与 Compose 项目名。更新应用、网关、Compose 和部署脚本，保留 `deploy/users` 与原 `.env`。
2. 首次启动建议使用 `local`。核对原 `TEAM_REVIEW_ADMINS`，这些账号现在也可维护组织权限、查看登录审计和结束会话。按需收缩名单。管理员名单只能在部署端调整。空名单不会自动提升第一个用户。
3. 在原部署目录运行 `docker compose up -d --build --force-recreate --wait`。默认沿用账号目录、协作授权和有效 MCP 令牌。所有浏览器需重新登录。先检查原档案、分组及未结审批，再接入企业身份源。
4. 新建独立的应急管理员账号，保护口令并演练恢复。保留 `deploy/users`，即使配置为企业登录也要挂载该文件。请勿将它、客户端密钥或环境文件放入仓库。

```dotenv
TEAM_AUTH_MODE=local
TEAM_ORGANIZATION=安全运营中心
TEAM_REVIEW_ADMINS=alice,recovery
TEAM_EMERGENCY_ADMINS=recovery
TEAM_IDLE_MINUTES=30
TEAM_SESSION_HOURS=8
```

| 模式 | 可登录的账号 |
| --- | --- |
| `local` | 网关账号文件中的有效本地成员。已完成企业绑定的账号仍需企业登录 |
| `hybrid` | 本地账号和企业登录并存。被显式绑定的本地账号只能走企业登录 |
| `oidc` | 企业登录和明确列出的应急管理员。应急账号须同时在本地账号文件和管理员名单内，不能绑定企业身份 |

## 接入身份提供方

在身份提供方注册机密 Web 客户端，启用授权码流程、PKCE S256、RS256 和 `client_secret_post`。回调地址精确填写浏览器使用的站点地址加 `/auth/callback`，例如 `https://tracelens.intra.example.com:8443/auth/callback`。443 省略端口。授权范围为 `openid profile`，请将用于分组的字符串数组放入 **ID Token**。

浏览器和应用容器都需信任相应的 HTTPS 证书。应用从固定的 issuer 读取发现文档，授权、令牌和 JWKS 端点必须与 issuer 同源。服务器不跟随重定向，不使用环境代理。内网证书可用 `TEAM_OIDC_CA_FILE` 指定容器内的受信 CA 文件。

### Keycloak

在目标 realm 创建客户端并配置组映射，使 ID Token 中 `groups` 数组包含下面的实际组名。如映射器使用完整路径，请将规则键改成对应路径，例如 `/SOC/Analysts`。

```dotenv
TEAM_AUTH_MODE=hybrid
TEAM_OIDC_PROVIDER=keycloak
TEAM_OIDC_ISSUER=https://id.example.org/realms/security
TEAM_OIDC_CLIENT_ID=tracelens
TEAM_OIDC_SECRET_FILE=/run/secrets/oidc_client
TEAM_OIDC_GROUP_CLAIM=groups
TEAM_OIDC_GROUPS='{"SOC":{"roles":["analyst"],"unit":"总部 / 终端分析","profile":"operator"},"Audit":{"roles":["auditor"],"unit":"审计","profile":"read"}}'
TEAM_OIDC_BINDINGS='{}'
TEAM_OIDC_REQUIRE_MFA=0
TEAM_OIDC_ACR='[]'
```

在私有部署目录添加 `compose.override.yaml`，将现有密钥文件只读提供给应用。确认容器内 UID 10001 可读，限制宿主机文件权限。密钥文件应位于源码目录外。

```yaml
services:
  app:
    secrets:
      - oidc_client
secrets:
  oidc_client:
    file: /etc/tracelens/oidc-client-secret
```

也可以通过部署系统注入 `TEAM_OIDC_SECRET`。文件设置优先。不要将含密钥的 Compose 展开结果、请求体、回调查询参数或令牌写入日志。

### Microsoft Entra ID

沿用上述回调和密钥配置，将提供方设为 `entra`，发行者使用 `https://login.microsoftonline.com/<租户 GUID>/v2.0`，客户端 ID 使用应用注册中的应用程序 ID。仅接受具体租户。配置组声明后以组对象 ID 匹配规则，或将 `TEAM_OIDC_GROUP_CLAIM` 设为 `roles` 并改用应用角色。发现文档、令牌签发方和组声明请在目标租户中实测。当前没有 Microsoft Graph 组溢出查询。缺少对应声明且无显式绑定时拒绝登录。

其他满足相同约束的提供方可使用 `TEAM_OIDC_PROVIDER=oidc`。SSO 接入参考 [Keycloak OIDC 端点](https://www.keycloak.org/securing-apps/oidc-layers)、[Microsoft 身份平台](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)、[OIDC ID Token 校验](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) 和 [OAuth 安全建议](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1)。

### 灰度与强制登录

1. 以 `hybrid` 重建容器。用本地管理员打开 **企业管理 → 身份源 → 检查连接**。该操作检查发现文档和公开签名密钥，不能验证客户端密钥、回调登记和具体用户的声明。
2. 分别用有授权组和无授权组的测试用户走完整登录。检查成员列表、功能权限、可见任务和审计。默认拒绝未命中规则的用户。多组命中只应用配置顺序中的第一条，不叠加权限。
3. 要求企业账号使用多因素认证时，先在身份提供方强制 MFA，再设置 `TEAM_OIDC_REQUIRE_MFA=1`。TraceLens 要求签名声明 `amr` 数组包含 `mfa`，或 `acr` 精确匹配 `TEAM_OIDC_ACR` 中经过组织确认的强认证等级。例如 `TEAM_OIDC_ACR='["urn:example:verified-mfa"]'` 只适用于签发该值的环境。缺失或不匹配时拒绝。此检查仅覆盖企业登录，本地与应急账号仍使用网关口令。
4. 确认管理入口、日常值守、独立审批和恢复通道可用后再切换 `oidc`。修改 `.env` 和密钥后重建容器。更换签发方、客户端或映射策略后请重新认证并核对授权。

## 绑定原工作区

- 首次自动登录用签发方与 `sub` 的组合识别账号，随机生成 `sso_` 开头的工作区名。显示名称仅供辨认。重名、邮箱相同或组名相同均不会合并工作区。
- 企业用户需接管原账号时，**在该用户首次登录前**由部署管理员从身份源核对本应用的 `sub`，设置 `TEAM_OIDC_BINDINGS='{"verified-subject":"alice"}'`。绑定优先于组映射，独立授予入口权限。保留 `deploy/users` 中的原账号、原分组、角色和档案。该身份可以继承原管理员权限，需双人核对，不要使用邮箱、昵称或其他应用中的标识。
- 禁止将同一主体绑定到第二个工作区，或把已绑定的账号交给另一个主体。已完成绑定的账号不能通过删除配置恢复密码登录。若需撤销误迁移，停止写入，按升级前完整备份回退。禁止直接修改数据库或复用离职账号名。

## 日常权限与审计

![企业管理中的组织成员、角色、来源与状态](identity-v1.1.png)

- **组织与成员** 支持按分组、账号和角色筛选。分组用于任务分派。协作职责包括值班负责人、分析员、审批人和审计员。审计员只读，不能兼任。自动映射成员由身份源策略维护。本地和显式绑定成员由管理员维护。个人档案仍按账号隔离。
- **角色权限** 将个人功能与协作职责分开控制。`standard` 开放全部个人功能，`operator` 可调查、自动化和导出，`read` 仅开放基础读取与个人偏好。仍需单独授予协作职责才能办理相应任务。可按调查、自动化、配置、模型、导出、MCP 六项能力创建自定义角色。导出控制覆盖应用导出入口，无法阻止复制已可见的内容。
- **登录会话** 支持退出自己的会话和管理员强制下线。默认空闲 30 分钟、最长 8 小时，配置范围分别为 1–1440 分钟、1–168 小时。企业会话也受 ID Token 到期时间限制。单实例应用重启清空浏览器会话，集群模式由 PostgreSQL 保存有效会话，退出 TraceLens 不结束身份源会话。已显示内容在浏览器下一次请求时才会刷新。
- **撤权** 单条会话下线不影响独立的 MCP 凭据。停用、全部下线、修改权限或所用自定义角色会结束该成员的浏览器会话并使旧 MCP 令牌失效。需要继续访问时重新签发。离职时先停用成员、交接未办任务，再撤销身份源与网关访问。管理员由部署端管理，移除管理员前先处理其会话和令牌。
- **安全审计** 管理员和审计员可筛选最近 300 条组织事件。数据库保留最近 5,000 条，包括登录结果、企业绑定、角色变更、会话下线和服务端报告导出等。协作办理意见仍在协作中心。审计库由部署主机管理员维护，没有外部不可篡改归档。

## 运行限制

身份源组变更在下一次登录时同步，没有 SCIM、后端单点登出或自动续签。紧急撤权需在 TraceLens 同步停用。企业成员的后台授权受最近一次认证到期时间和会话最大时长限制，授权过期后不再领取新值守任务，MCP 访问失效。已经发出的请求可能继续执行。持续值守请安排交班和重新认证。

默认使用 SQLite 和单进程会话。分组不提供租户级隔离。企业部署使用 PostgreSQL 和独立的租户标识。多节点运行请使用[集群模式](cluster.md)，不要通过共享 SQLite 卷启动多个副本。
