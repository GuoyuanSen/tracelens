# TraceLens Team 云原生部署与运行监控

v1.2.0 提供 Helm Chart、Web 和 Worker 独立滚动升级、可选 HPA、Prometheus 采集、告警规则及 Grafana 看板。所有部署文件都在 Team ZIP 和源码仓库中。已有 Docker Compose 集群可以直接使用[监控叠加文件](#compose-监控)。

![平台管理员查看集群调度趋势、最近一次指标抓取和运行检查](monitoring-v1.2.png)

## 部署边界

- Chart 目标环境为 Kubernetes 1.29+、Helm 3 与 PostgreSQL 17。准备 Bash、Docker、kubectl、OpenSSL 和组织受信的站点证书。应用镜像由管理员使用 Team 包中的 Dockerfile 构建并推送到自己的镜像仓库。发布附件未预装镜像。
- 默认 2 个 Web Pod 和 2 个 Worker Pod。每个 Web Pod 含一个 Caddy 容器，负责 HTTPS 和本地密码认证，通过共享 Unix 套接字连接应用。密码哈希仅挂载到网关，应用取得有效账号名清单。Worker 不提供业务入口。
- Chart 连接预先准备的 PostgreSQL，默认不创建数据库、持久卷、证书管理器、Ingress 控制器或监控平台。请为每套部署准备独立的 PostgreSQL 实例及数据库。单集群调度不提供数据库主备切换。入口、数据库和跨主机冗余仍需运维方配置。
- 部署前核对目标 Kubernetes 上下文与命名空间，限制 Secret 和工作负载管理权限。敏感值从已有 Secret 读取。不要把令牌、私钥、口令或用户哈希写入 Helm values 或提交到仓库。

## 1. 构建与准备

以下命令在 Team 包根目录执行。示例中的域名、上下文、证书和仓库地址需要按实际环境替换。使用相同的发布名和命名空间进行后续升级，发布名最长 24 个字符。

```bash
export TL_CONTEXT=your-kube-context TL_NAMESPACE=security TL_RELEASE=trace
export TL_REPO=registry.example.org/security/tracelens-team
docker build -t "$TL_REPO:2.1.2" .
docker push "$TL_REPO:2.1.2"
kubectl --context "$TL_CONTEXT" create namespace "$TL_NAMESPACE"
```

准备与工作节点架构匹配的镜像。跨架构可使用 Buildx 构建多平台镜像。私有仓库按需通过 `imagePullSecrets` 指定已有拉取凭据。命名空间已经存在时跳过创建。请先在测试命名空间完成验收。

新部署先运行以下命令。已有 Team 请保留原账号和密钥，跳过已有账号的创建。

```bash
bash deploy/add-user.sh ops
bash deploy/add-user.sh alice
sh deploy/setup-postgres.sh
```

`ops` 用于平台管理，`alice` 用作首位租户管理员。密钥脚本只创建缺失的文件。**请在导入前将 `deploy/secrets/owner` 替换为目标数据库初始化账号的真实口令。** 对已初始化的数据库，`deploy/secrets/app` 必须与现有 `tl_runtime` 口令一致。脚本不会变更数据库密码。请通过组织批准的密钥工具更新受限目录下的文件。初始化账号需要创建专用角色、Schema、表及 RLS 策略的权限。

```bash
bash deploy/kubernetes-secrets.sh "$TL_CONTEXT" "$TL_NAMESPACE" /secure/site.crt /secure/site.key
```

该脚本以 server-side apply 更新目标命名空间的六份 Secret，使用前先核对同名资源。它会提取纯账号名清单供应用验证，可用下表对接已有 Secret 管理系统。

| 默认 Secret 名称 | 数据键 | 用途 |
| --- | --- | --- |
| `tracelens-owner` | `password` | 仅供安装和升级前的初始化 Job 使用 |
| `tracelens-db` | `password` | 应用运行角色和初始化 Job 使用 |
| `tracelens-users` | `users`、`active` | Caddy 账号哈希和有效账号名清单 |
| `tracelens-tenants` | `tenants.json` | [各租户连接及身份绑定](tenants.md#连接与企业身份) |
| `tracelens-tls` | `tls.crt`、`tls.key` | 站点证书链和私钥，使用 TLS 类型 |
| `tracelens-monitoring` | `token` | 指标专用 Bearer 令牌，32–512 个可打印非空格 ASCII 字符 |

## 2. 安装与检查

把下方配置保存到受控的 `site.yaml`。数据库默认使用 `verify-full`。使用私有 CA 时，另行创建包含 `ca.crt` 的 Secret，并通过 `database.caSecret` 挂载。入站站点 TLS 与数据库 TLS 独立配置。

```yaml
image:
  repository: registry.example.org/security/tracelens-team
  tag: "2.1.2"
site:
  host: trace.intra.example.org
  port: 443
  organization: 安全运营中心
  platformAdmins: ops
  configRevision: "1"
database:
  host: postgres.intra.example.org
  name: tracelens
  owner: postgres
  sslmode: verify-full
  caSecret: postgres-ca
  poolSize: 12
web:
  replicas: 2
worker:
  replicas: 2
  slots: 2
```

```bash
chart=deploy/helm/tracelens
flags=(--kube-context "$TL_CONTEXT" --namespace "$TL_NAMESPACE")
helm lint "$chart" -f site.yaml --strict
helm upgrade --install "$TL_RELEASE" "$chart" "${flags[@]}" -f site.yaml --wait --timeout 10m
helm test "$TL_RELEASE" "${flags[@]}" --logs
kubectl --context "$TL_CONTEXT" -n "$TL_NAMESPACE" get deployments,pods,services,pdb
```

`helm test` 通过独立测试 Pod 校验证书、站点域名、Service 和登录配置。预期输出 `TLS, gateway and Team authentication options OK`。测试 Pod 仅投影公开证书，保留至下次测试以方便读取日志。

- 初始化 Job 使用 PostgreSQL 事务锁，支持对 v1.1.2 表结构增量升级。可由 DBA 先在同版本镜像内执行 `python -m tracelens.postgres`，再设置 `database.initialize=false` 跳过 Hook。不要将所有者凭据挂给常驻 Pod。
- 默认 Service 为 ClusterIP，名称为 `tl-<发布名>`，443 指向 Caddy 的 8443。`site.host` 和 `site.port` 必须匹配浏览器实际使用的 HTTPS 地址。可通过内网负载均衡或启用 `ingress.enabled` 接入。Ingress 控制器需使用 HTTPS 回源、保留原始 Host，按控制器要求配置 `ingress.className` 和 `ingress.annotations`。注意保护 MCP 的 Authorization 头及 OIDC 回调。
- 登录后用平台账号进入 **租户管理** 创建租户，打开 **集群管理 → 运行监控** 检查角色副本和队列。企业登录设置见[身份管理](identity.md)。`auth.mode` 可选 local、hybrid 或 oidc。开启企业登录后指定 `auth.oidc.issuer`、`clientId` 和 `secretName`，Secret 的键为 `client`。自签 CA 使用 `auth.oidc.caSecret`，键为 `ca.crt`。
- 旧版默认租户可通过 `site.policySecret` 引用已有 Secret，允许的键包括 `TEAM_OIDC_BINDINGS`、`TEAM_OIDC_GROUPS`、`TEAM_OIDC_ACR` 和原有模型、TDP、通知配置。具体白名单见 `templates/workloads.yaml`。迁移前核对原有绑定，避免原账号失去入口。变更站点、用户或其他挂载配置后，增加 `site.configRevision` 并执行 Helm 升级，让所有进程重新加载配置。

## 3. 扩缩容与升级

分别调整 `web.replicas` 和 `worker.replicas`，重复执行上方 `helm upgrade --install`。每个 Worker 默认 2 个并发槽位，取值 1–8。数据库连接池上限按进程设置，容量规划要计入滚动更新期间的额外 Pod、初始化任务和管理连接。

可按角色设置 `autoscaling.enabled=true`、`minReplicas`、`maxReplicas` 和 `cpu`。HPA 依赖集群资源指标 API 及有效的 CPU requests。启用后 Helm 不在 Deployment 中固定该角色的副本数。每个角色默认一个 PDB，至少保留一个可用副本。拓扑分布使用主机名作为偏好，单节点环境仍可调度。请自行验证多主机分布和实际冗余。

滚动更新默认 `maxUnavailable=0`、`maxSurge=1`。退出时先进入排空状态，停止新任务领取并等待在途工作。`terminationGracePeriodSeconds` 默认 90 秒，超时后仍可能中断。未结束的任务按[租约和接管规则](cluster.md#任务接管语义)处理。正常缩容后临时 Pod 登记会被清理。异常退出依靠心跳超时识别。

**升级与回退前先备份数据库和凭据。** 从 Compose 集群迁移时保留同一套数据库和账号配置，先排空并停止旧的调度器。请勿把两套不同版本的 Worker 长期连接到同一业务数据库。SQLite 部署需要先[停服迁移](tenants.md#停服迁移)。

```bash
helm history "$TL_RELEASE" "${flags[@]}"
helm rollback "$TL_RELEASE" "${TL_REVISION:?先设置已验证的修订号}" "${flags[@]}" --wait --timeout 10m
helm test "$TL_RELEASE" "${flags[@]}" --logs
```

用 `export TL_REVISION=3` 等命令指定实际核对过的修订号。Helm 回滚恢复 Kubernetes 资源和镜像配置，不回滚独立 Secret 或数据库写入。回退程序前确认兼容当前表结构。需要恢复数据库时先停写并核对期间新增的数据和已撤销的授权。

## 4. 监控与告警

内部诊断端口为 9109。`/live` 检查进程心跳线程，`/ready` 检查节点状态、数据库和 Web 套接字。数据库断连时就绪检查失败，避免仅因数据库故障反复重启全部容器。`/metrics` 仅接受指标专用 Bearer 令牌。站点网关不代理该端点。集群内部传输为 HTTP，需限制网络可达范围，不要发布到公网。对内部传输有加密要求时使用受信服务网格或监控代理。

- **Prometheus Operator**　先安装对应 CRD 和 Operator，开启 `monitoring.serviceMonitor` 与 `monitoring.prometheusRule`，按组织的资源选择器设置 `monitoring.labels`。Prometheus 必须获准发现对应命名空间和读取抓取凭据。`monitoring.namespace` 用于网络策略的来源命名空间。若使用 Grafana sidecar，按标签约定设置 `monitoring.dashboardConfigMap=true` 和 `monitoring.grafanaLabels`。
- **独立 Prometheus**　参考 `monitoring/prometheus.example.yaml`。修改无头服务 DNS、命名空间及发布名，挂载指标令牌和 Chart 的 `files/alerts.yaml`。按 Pod 抓取。用 `up` 检查真实抓取状态，避免只看聚合后的图表。Prometheus 报警通知需自行配置 Alertmanager。
- **Grafana**　导入 `deploy/helm/tracelens/files/dashboard.json`。选择 Prometheus 数据源、命名空间和集群。8 个面板覆盖副本、进程与数据库、队列、等待时间、请求速率、P95 耗时、接管和过期租约。
- **网络策略**　可开启 `networkPolicy.enabled`。需 CNI 支持 NetworkPolicy。默认允许配置的网关命名空间访问 HTTPS，监控命名空间访问 9109，并允许本次 Helm 测试 Pod 访问网关。此策略仅覆盖入站，数据库、身份源和外部数据源的出站策略需按部署环境控制。

| 指标 | 含义与聚合 |
| --- | --- |
| `tracelens_database_up`、`tracelens_process_ready` | 各进程数据库读取和处理状态，按实例看故障 |
| `tracelens_cluster_nodes`、`tracelens_cluster_worker_slots` | 共享节点与槽位快照，按集群、角色和状态取最大值，避免重复求和 |
| `tracelens_cluster_jobs`、`tracelens_cluster_oldest_wait_seconds` | 按状态统计的队列记录、已到期任务最久等待时长 |
| `tracelens_cluster_expired_leases`、`tracelens_cluster_events_last_hour` | 过期租约和最近一小时保留的完成、失败、接管事件 |
| `tracelens_http_requests_total`、`tracelens_http_request_duration_seconds` | Web 应用处理的响应类别计数与耗时直方图，跨实例合并速率或桶 |

应用导出的标签不含租户名、用户名、调查目标、路径和令牌。Prometheus 自身的服务发现可能附加 Pod 地址等基础设施元数据。应用指标不覆盖网关直接处理的请求。平台页显示当前接入进程的最近抓取和请求数，切换 Web 节点后数值可能不同。调度曲线按 5 分钟聚合最近 12 个时间段，事件保留上限与[调度中心](cluster.md)一致。

8 条告警覆盖单个抓取目标失败、数据库不可用、角色节点全部离线、冗余下降、持续积压、过期租约、待核实外发与 Web 错误率。按实际 SLO 调整阈值。若全部目标从服务发现中消失，还需独立的目标缺失或外部探测告警。

## Compose 监控

现有 v1.1.2 Compose 集群可以只升级应用和启用监控叠加文件。沿用原项目名，先[备份与排空](cluster.md)。更新脚本会保留已有数据库密钥，并创建缺失的监控令牌。

```bash
sh deploy/setup-postgres.sh
docker compose -f compose.cluster.yaml -f compose.monitoring.yaml up -d --build --wait
```

Prometheus 默认只绑定主机回环地址 [127.0.0.1:9090](http://127.0.0.1:9090)，可设置 `TEAM_PROMETHEUS_PORT`。默认保留 15 天监控数据。不要将该未配置独立登录的端口直接暴露到外部网络。普通 Local、SQLite Team 和原有单实例启动流程不需要监控组件。

参考 [Helm Hook 生命周期](https://helm.sh/docs/topics/charts_hooks/)、[Kubernetes Pod 生命周期](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/)、[HPA](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/)、[Prometheus 指标格式](https://prometheus.io/docs/instrumenting/exposition_formats/)和 [Prometheus Operator API](https://prometheus-operator.dev/docs/api-reference/api/)。
