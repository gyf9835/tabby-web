# Tabby Web

## Note on project status

> [!IMPORTANT]  
> At this time I don't have the time to work on `tabby-web` and won't be able to provide help or support for it. I'm still happy to merge any fixes/improvement PRs. :v:


![](docs/screenshot.png)

This is the Tabby terminal, served as a web app. It also provides the config sync service for the Tabby app.

# 🍴 Fork note: MCP Server（本 fork 新增功能）

本 fork 在上游 tabby-web 之上新增了 **MCP (Model Context Protocol) 服务器**：任何 MCP 客户端（ZCode / Claude / mcpjungle 等）都可以把 tabby-web 当作 SSH 工具的 MCP 上游，直接使用其中已同步的 Tabby SSH 配置。

> 代码在分支 [`feature/mcp-server-tabby-1.0.189`](https://github.com/gyf9835/tabby-web/tree/feature/mcp-server-tabby-1.0.189)，`master` 尚未合并。
> 镜像由 GitHub Actions 构建并通过冒烟测试后发布到 `ghcr.io/gyf9835/tabby-web:mcp`；
> 部署步骤见该分支的 [deploy/README.md](https://github.com/gyf9835/tabby-web/blob/feature/mcp-server-tabby-1.0.189/deploy/README.md)。

- **`/mcp` 端点**：Streamable HTTP（JSON-RPC），实现 `initialize` / `tools/list` / `tools/call`，无状态、纯 JSON 响应，零额外协议依赖
- **工具集**：`list_servers` / `ssh_exec` / `sftp_read` / `sftp_write`，对象是已同步的 Tabby SSH 配置（按 Tabby 真实的数据结构解析：`profile.options`、分组 id、分组默认值、带类型的 vault secret）
- **凭据**：Tabby 只在开启「加密配置」时才同步 SSH 密码和私钥。每个 MCP token 自带一份其所属用户的保险库密码密文（`HKDF-SHA256(token + pepper)` 作密钥的 AES-256-GCM，pepper 存在数据库里），服务端用它按 Tabby vault 算法（PBKDF2-SHA512 ×100k + AES-256-CBC）解密；服务器上没有全局的保险库密码
- **连接方式**：tabby-web 自己是 SSH 客户端（OpenSSH，密码用 sshpass、私钥落临时文件），经 tabby-connection-gateway 的 WebSocket 中继到目标服务器。SSH 握手与流量端到端加密，网关只是中继；但 tabby-web 进程内持有凭据明文，并且不校验目标服务器的主机密钥
- **按客户端分组授权**：`McpClient`（token + `allowed_groups`），每个 token 绑定一个用户，不同 agent 只能看到、操作各自分组内的服务器。服务端只保存 token 的 SHA-256 哈希，token 只在创建时显示一次；Tabby 的 `config_sync_token` **不能**访问 `/mcp`
- **管理方式**：CLI（`/manage.sh create_mcp_client <name> --groups "home,vps"`，另有 `list_mcp_clients`、`delete_mcp_client`，以及 Tabby 里改了保险库密码后的 `--reencrypt` 和换 token 的 `--rotate`）+ Django admin（不显示 token）
- **输出控制**：`ssh_exec` / `sftp_read` 默认最多返回 30 KB（`max_bytes` 最高 256 KB），被截断时结果里带 `truncated` 和原始大小；超大输出只计数、不占内存
- **自动同步**：任意设备通过 Tabby 同步新增或修改的服务器后，下一次工具调用即生效，无需重启
- **可选**：本地用户名/密码登录（含失败锁定），默认关闭，`LOCAL_AUTH_ENABLED=true` 开启

已知限制：`sftp_read` / `sftp_write` 是通过 SSH 执行 `cat`（没有列目录、改权限）；不支持跳板机（jumpHost）和需要交互的两步验证。

**为什么内置的网页客户端固定在 1.0.189-nightly.2**：上游 Tabby 的新版 `tabby-ssh` 把 SSH 实现换成了 `russh`，那是一个 **Rust 原生模块，没有浏览器构建**。tabby-web 的网页端在浏览器里加载插件，所以比 1.0.189 新的 `tabby-ssh` 在网页端根本起不来（`tabby-web-container` 还会因为 russh 没有 mock 而抛错），而且 1.0.190+ 的 `tabby-web-container`/`tabby-core` 还有一组让网页端白屏的回归问题（`@angular/compiler` 注册顺序、`util` 没有 TextEncoder 等，见 commit `1f98de9`；`add_version.py` 当时试过补丁，又在 `af1b098` 回退）。这和 MCP server 代码无关：MCP 只依赖后端 `profiles.py` 能解析同步过来的配置，不依赖网页端客户端版本。升级内置客户端版本时，要确认目标版本的 `tabby-ssh` 在浏览器里还能跑，不是简单地填个新版本号（`Dockerfile` 的 `BUNDLED_TABBY` / workflow 的 `bundled_tabby` 输入项）。

> ⚠️ 这是 fork 私有增强，不属于上游 Eugeny/tabby-web 的功能。


# How it works

Tabby Web serves the [Tabby Terminal](https://github.com/Eugeny/tabby) as a web application while managing multiple config files, authentication, and providing TCP connections via a [separate gateway service](https://github.com/Eugeny/tabby-connection-gateway).

# Documentation

- **[Deployment Guide](docs/DEPLOYMENT.md)** - Complete guide for production deployment
- **[Connection Gateway](https://github.com/Eugeny/tabby-connection-gateway)** - For SSH/Telnet connections

# Requirements

## Software Requirements

* Python 3.10+ (3.12 recommended)
* Node.js 18+ (for frontend build)
* A database server supported by Django (MariaDB, Postgres, SQLite, etc.)
* Storage for distribution files - local, S3, GCS or others supported by `fsspec`
* Docker and Docker Compose (for containerized deployment)

## System Requirements

### Minimum (Build & Run)

| Resource | Requirement |
|----------|-------------|
| CPU | 2 cores |
| RAM | 2GB (4GB recommended for building) |
| Disk | 5GB |

> **Note:** Building the Docker image requires significant memory for the frontend compilation step. If you're running on a memory-constrained system (like Oracle Cloud Free Tier), consider using a pre-built image or building on a machine with more RAM.

### Runtime Only (Pre-built Image)

| Resource | Requirement |
|----------|-------------|
| CPU | 1 core |
| RAM | 512MB |
| Disk | 1GB + app distributions |

### Recommended (Production)

| Resource | Requirement |
|----------|-------------|
| CPU | 2+ cores |
| RAM | 2GB |
| Disk | 10GB |

## Docker Build Requirements

Building the Docker image requires significant resources due to the frontend compilation:

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| RAM | 2 GB | 4 GB |
| CPU | 2 cores | 4 cores |
| Disk | 5 GB | 10 GB |

**Note:** The frontend build (webpack/Angular) is memory-intensive. If building on constrained systems (like Oracle Cloud Always Free tier with 1GB RAM), consider:
- Using pre-built images from a CI/CD pipeline
- Building on a larger machine and pushing to a registry
- Adding swap space (not recommended for production)

# Quickstart (using `docker-compose`)

You'll need:

* OAuth credentials from GitHub, GitLab, Google or Microsoft for authentication.
* For SSH and Telnet: a [`tabby-connection-gateway`](https://github.com/Eugeny/tabby-connection-gateway) to forward traffic.

## Option 1: Pre-built Image (Recommended)

Use the pre-built image from GitHub Container Registry - no build required:

```bash
docker-compose -f docker-compose.prebuilt.yml up -d
```

The image is available at `ghcr.io/eugeny/tabby-web:latest`.

## Option 2: Build from Source

If you need to customize the build:

```bash
export DOCKER_BUILDKIT=1
docker-compose up -d
```

---

Both options will start Tabby Web on port 9090 with MariaDB as a storage backend.

For SSH and Telnet, once logged in, enter your connection gateway address and auth token in the settings.

## Environment variables

* `DATABASE_URL` (required).
* `APP_DIST_STORAGE`: a `file://`, `s3://`, or `gcs://` URL to store app distros in.

### Authentication Providers

Only providers with credentials configured will appear as login options. Set the following environment variables for each provider you want to enable:

| Provider | Environment Variables |
|----------|----------------------|
| GitHub | `SOCIAL_AUTH_GITHUB_KEY`, `SOCIAL_AUTH_GITHUB_SECRET` |
| GitLab | `SOCIAL_AUTH_GITLAB_KEY`, `SOCIAL_AUTH_GITLAB_SECRET` |
| Google | `SOCIAL_AUTH_GOOGLE_OAUTH2_KEY`, `SOCIAL_AUTH_GOOGLE_OAUTH2_SECRET` |
| Microsoft (multi-tenant) | `SOCIAL_AUTH_MICROSOFT_GRAPH_KEY`, `SOCIAL_AUTH_MICROSOFT_GRAPH_SECRET` |
| Azure AD (single-tenant) | `SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_KEY`, `SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_SECRET`, `SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_TENANT_ID` |
| Auth0 | `SOCIAL_AUTH_AUTH0_DOMAIN`, `SOCIAL_AUTH_AUTH0_KEY`, `SOCIAL_AUTH_AUTH0_SECRET` |
| Generic OIDC | `SOCIAL_AUTH_OIDC_OIDC_ENDPOINT`, `SOCIAL_AUTH_OIDC_KEY`, `SOCIAL_AUTH_OIDC_SECRET` |

For Auth0, set the callback URL to: `https://your-domain/api/1/auth/social/complete/auth0/`

### Generic OIDC Provider

The generic OIDC provider works with any OpenID Connect compliant identity provider, including:
- **Authentik** - Self-hosted identity provider
- **Authelia** - Self-hosted authentication server
- **Keycloak** - Open source identity management
- **Okta** - Enterprise identity platform
- And any other OIDC-compliant provider

Configuration:
- `SOCIAL_AUTH_OIDC_OIDC_ENDPOINT`: The OIDC discovery endpoint (e.g., `https://authentik.example.com/application/o/<app-slug>/`)
- `SOCIAL_AUTH_OIDC_KEY`: Client ID from your identity provider
- `SOCIAL_AUTH_OIDC_SECRET`: Client secret from your identity provider
- `SOCIAL_AUTH_OIDC_NAME` (optional): Custom button text (default: "SSO")

Set the callback URL to: `https://your-domain/api/1/auth/social/complete/oidc/`

**Note on MFA:** Multi-factor authentication is handled by your identity provider. Enable MFA in Authentik, Authelia, or your chosen provider to require 2FA for Tabby Web logins.

### Local (username/password) authentication

Self-hosted instances can log in without any OAuth provider. Local auth is
**disabled by default**; enable it with:

| Variable | Default | Description |
|----------|---------|-------------|
| `LOCAL_AUTH_ENABLED` | `false` | Show the username/password form on `/login` and accept `/api/1/auth/local/login` |
| `LOCAL_AUTH_REGISTRATION_ENABLED` | `false` | Allow self-registration at `/api/1/auth/local/register` |
| `LOCAL_AUTH_LOCKOUT_THRESHOLD` | `3` | Consecutive failed attempts before an account is locked |
| `LOCAL_AUTH_LOCKOUT_MINUTES` | `60` | How long the lockout lasts |

Once enabled, create the first account either by turning on registration
temporarily, or from the admin panel:

```shell
docker-compose exec tabby /manage.sh createsuperuser
```

Accounts can be created and managed at `/admin/`; the same credentials work on
`/login`. Users may also sign in with their e-mail address instead of username.

After `LOCAL_AUTH_LOCKOUT_THRESHOLD` consecutive failures the account is locked
for `LOCAL_AUTH_LOCKOUT_MINUTES`, regardless of whether the submitted password is
correct. The counter is per submitted username (case-insensitive) and resets on
a successful login, so unknown usernames are throttled identically and cannot be
used to enumerate accounts. Locked accounts return HTTP 429 and the login form
shows the remaining time. Lock state is stored in the database, so it survives
restarts and is shared between workers.

**Note on MFA:** Local accounts have no second factor. If you need MFA, use an
OIDC provider instead (or in addition).

### Azure AD Single-Tenant

For organizations that want to restrict login to a specific Azure AD/Entra ID tenant (instead of allowing any Microsoft account), use the Azure AD single-tenant provider:

- `SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_KEY`: Application (client) ID from Azure portal
- `SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_SECRET`: Client secret
- `SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2_TENANT_ID`: Directory (tenant) ID

Set the callback URL to: `https://your-domain/api/1/auth/social/complete/azuread-tenant-oauth2/`

When registering your app in Azure portal, select "Accounts in this organizational directory only" for supported account types.

## Adding Tabby app versions

* `docker-compose run tabby /manage.sh add_version 1.0.163`

You can find the available version numbers [here](https://www.npmjs.com/package/tabby-web-container).

# Development setup

Put your environment vars (`DATABASE_URL`, etc.) in the `.env` file in the root of the repo.

For the frontend:

```shell
cd frontend
yarn
yarn run build # or yarn run watch
```

For the backend:

```shell
cd backend
poetry install
./manage.py migrate # set up the database
./manage.py add_version 1.0.156-nightly.2 # install an app distribution
PORT=9000 poetry run gunicorn # optionally with --reload
```

# Security

* When using Tabby Web for SSH/Telnet connectivity, your traffic will pass through a hosted gateway service. It's encrypted in transit (HTTPS) and the gateway servers authenticate themselves with a certificate before connections are made. However there's a non-zero risk of a MITM if a gateway service is compromised and the attacker gains access to the service's private key.
* You can alleviate this risk by [hosting your own gateway service](https://github.com/Eugeny/tabby-connection-gateway), or your own copy of Tabby Web altogether.
