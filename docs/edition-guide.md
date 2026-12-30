# TraceLens 5.0 选型与安装

只在自己的电脑上整理证据或练习调查，选 **Local**。需要多人分别登录、分派任务和独立审批，选 **Team**。已经收到团队站点地址的成员，直接在浏览器中登录即可。已有 2.x 工作区请先看[升级指南](upgrade-v3.md)。

如果旧版 Local ZIP 启动时提示找不到 `tracelens.identity`，请下载 v3.1.1 或更新的完整 Local 压缩包，解压到新目录并保留原有数据目录。

## 选择安装包

在 [TraceLens 发布页](https://github.com/GuoyuanSen/tracelens/releases)找到 **v5.0.0**，展开 Assets，根据下表选择文件。下载后将文件的 SHA-256 与发布页上的摘要比对，不一致时停止安装。需要 ZIP 时，认准文件名中的 Local 或 Team。GitHub 自动生成的 Source code 压缩包是完整仓库快照。

| 使用环境 | 文件名 | 如何启动 |
| --- | --- | --- |
| Windows x64 个人电脑 | `TraceLens-Windows-x64-v5.0.0-Setup.exe` | 运行安装向导，从开始菜单打开 TraceLens |
| Apple 芯片 Mac（ARM64，M 系列） | `TraceLens-macOS-arm64-v5.0.0.dmg` | 打开 DMG，将 TraceLens 拖入“应用程序”，从那里启动 |
| Intel Mac（x64） | `TraceLens-macOS-x64-v5.0.0.dmg` | 打开对应的 Intel DMG，同样从“应用程序”启动 |
| Windows、macOS 或 Linux 上自行运行 Local | `TraceLens-Local-v5.0.0.zip` | 先装 Python 3.9+，解压后分别使用 `start.bat`、`start.command` 或 `python3 run.py` |
| 由管理员部署 Team | `TraceLens-Team-v5.0.0.zip` | 解压到部署主机，按下表选择部署方式，配置 HTTPS、身份与持久化存储 |

在 Mac 的“关于本机”里查看芯片或处理器。三种桌面包都内置 Python。Windows 安装包未使用发行证书签名，macOS 应用采用临时签名、未经 Apple 公证。请遵守组织的软件安装策略，遇到策略拦截时交由管理员核对。

**本机启动后**，保留启动器或终端窗口。桌面版只监听 `127.0.0.1`，自动选择可用端口，可点 **打开工作台** 返回。Local ZIP 默认访问 `http://127.0.0.1:8765`。两者在相同系统账号下共用默认数据目录，不要同时打开同一工作区。详见[本机启动与端口设置](local.md)。

## 选择部署方式

| 需要什么 | 选择 | 数据和运维责任 |
| --- | --- | --- |
| 个人调查、离线演练、整理已有报告 | [Local](local.md) | 本机 SQLite，由本人保护系统账号、数据目录和备份。单人演练无法提供人员分离 |
| 一个组织通过内网站点协作 | [标准 Team](deployment.md#在部署主机上启动) | Docker Compose v2，单应用实例，本地持久卷保存各账号 SQLite 和共享协作库 |
| 多个组织分别管理成员、策略和配额 | [PostgreSQL Team](tenants.md) | PostgreSQL 17，按租户隔离。需独立平台管理员及数据库备份方案 |
| 需要共享会话、任务接管或分别扩容 | [Compose 集群](cluster.md)或 [Kubernetes](kubernetes.md) | PostgreSQL 17，Web 与 Worker 分开部署。Helm 使用外置数据库，需单独安排容灾 |

后三种方式共用 Team ZIP。单机 Compose 集群仍共用宿主机和数据库。需要跨主机冗余或数据库故障切换时，应另外规划。已有标准 Team 若准备更换存储，请单独评估[停服迁移](tenants.md#停服迁移)。

## 谁负责什么

- **Local 使用者**　控制本机目录和连接，自己决定是否启用模型或 MCP。默认数据在用户主目录下的 `.local/share/tracelens-tdp/`。加入 Team 时，本机档案和密钥不会自动上传。不要把个人数据库直接放进团队数据卷。
- **Team 成员**　使用个人账号登录，确认租户与数据源后处理任务。个人档案和凭据按账号隔离。接到协作任务可查看获授权的摘要和引用，不会因此取得发起人的完整档案。需要调查、审批或导出时分别确认相应权限。
- **组织或租户管理员**　在 **系统管理 → 企业管理** 维护组织成员、角色和安全审计。个人功能权限与协作职责分开授予。需独立审批时安排不同账号，审计员只读。详见[登录与授权](identity.md)。
- **平台管理员**　在 PostgreSQL 部署中使用独立账号管理租户、配额与管理员任命。平台管理界面不提供业务档案读取入口。
- **部署运维人员**　维护站点、证书、允许连接的服务、持久化存储和备份。主机和数据库管理员能接触底层数据，请限制运维权限并保护备份。应用未对保存的密钥和备份做加密，需另行采用受控的加密存储。

## 第一次登录后

有调查权限时，先在测试工作区用[合成事件](product.md#首次使用)核对 **工作台 → 运营概览 → 业务页面**。运营概览只汇总当前可见的已有记录，不会触发同步。需要接入组织数据时，再按[数据源指南](fusion.md)确认授权范围。外部模型、只读连接、定时任务及 [MCP 客户端](mcp.md)各有独立配置，启用前应核对接收方和允许传出的内容。

[返回手册](README.md) · [产品操作指南](product.md) · [2.x 升级与回退](upgrade-v3.md)

## 交付前的独立检查

核对正式版摘要后，将 ZIP 解压到全新目录。先执行 `python3 -ISB scripts/delivery.py inspect`，再执行 `python3 -ISB scripts/delivery.py drill --copies 2 --cases 48`。检查旧版升级、重启、备份和恢复。企业签名、授权、基础设施与数据保护需要由组织另行核验。[完整交付检查说明](delivery.md)

## 发布方检查

[冷备恢复、升级与压测](reliability.md) · [使用组织的桌面发行证书](signing-guide.md)
