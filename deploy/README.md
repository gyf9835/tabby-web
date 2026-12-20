# 部署到自己的服务器（tabby-web + MCP Server）

适用于分支 `feature/mcp-server-tabby-1.0.189`：上游 tabby-web，加上本 fork 的
MCP server（`/mcp`）和可选的本地账号登录。

| 组件 | 作用 | 默认端口 |
| --- | --- | --- |
| `tabby` | tabby-web：网页终端、配置同步、MCP server（`/mcp`） | 宿主机 9090 → 容器 80 |
| `tabby-connection-gateway` | 上游连接网关，WebSocket → TCP 的透明中继（未改动） | 宿主机 9091 → 容器 9000 |

MCP 的每一次 SSH 连接都由 **tabby-web 容器发起**，经内网里的网关中继到目标服务器的 22 端口。
网关只需要 token，看不到 SSH 明文；tabby-web 本身就是 SSH 客户端，能解密 synced 配置里的凭据。

## 1. 获取镜像

每次 push 到 `feature/mcp-server-tabby-1.0.189`、`feature/mcp-server` 或 `master`，
GitHub Actions（`.github/workflows/publish-mcp-image.yml`）会：

1. 构建镜像并以 `sha-<commit>` 标签推到 `ghcr.io/gyf9835/tabby-web`；
2. 在 Linux 上对这个镜像做冒烟测试（镜像内的单元测试、真实 sshd + 真实网关下的
   密码/密钥/带口令密钥登录、文件读写、分组权限）；
3. **测试通过后**才把 `mcp` 标签和分支标签指向它。

所以 `ghcr.io/gyf9835/tabby-web:mcp` 永远是通过测试的版本。想指定内置的网页客户端版本，
在 Actions 页面手动运行（Run workflow）并填写 `bundled_tabby`。

也可以在服务器上从源码构建（国内网络需要能访问 rustup / npm 的镜像或代理）：

```sh
docker build -t ghcr.io/gyf9835/tabby-web:mcp --build-arg EXTRA_DEPS=gcsfs .
```

镜像包目前是公开的（2026-12-20 确认），服务器上可以直接 `docker compose pull`。
如果以后在 GitHub 仓库页 → Packages → tabby-web → Package settings 把它改成私有，就需要先用带
`read:packages` 权限的 PAT 登录：`docker login ghcr.io`。

## 2. 升级现有的 tabby-web 实例

### 2.1 准备

```sh
git clone -b feature/mcp-server-tabby-1.0.189 https://github.com/gyf9835/tabby-web.git
cd tabby-web/deploy
```

先把旧容器的环境变量记下来（含密钥，别外传），然后停掉旧容器并备份数据卷：

```sh
docker inspect tabby-web-tabby-1 --format '{{json .Config.Env}}' > ~/tabby-old-env.json
docker stop tabby-web-tabby-1
docker run --rm -v tabby-web_tabby_data:/data:ro -v "$PWD":/backup alpine \
    tar czf /backup/tabby-data-$(date +%F).tgz -C /data .
```

`tabby-web-tabby-1` 和 `tabby-web_tabby_data` 换成你实际的名字（`docker ps -a`、`docker volume ls`）。

### 2.2 写 `.env`

```sh
cp .env.example .env && chmod 600 .env
openssl rand -hex 32    # → DJANGO_SECRET_KEY
openssl rand -hex 16    # → GATEWAY_TOKEN
```

必填的设置：

- `DJANGO_SECRET_KEY`：登录会话的签名密钥。不设置时 compose 会拒绝启动（旧实例没设它，且开着 `DEBUG`）。
- `GATEWAY_TOKEN`：网关和 tabby-web 共用，**新生成，不要复用旧值**。Tabby 客户端里的
  "custom connection gateway token" 也要同步改成新值。
- `MCP_VAULT_PASSWORD`：Tabby 的保险库（Vault）密码。Tabby 只在开启加密时才同步 SSH 密码和私钥，
  所以没有它 MCP 工具就登录不了任何服务器。
- 登录方式：没有配置任何 OAuth 提供方时，网页端只有开了本地账号登录才有入口。`.env` 里设
  `LOCAL_AUTH_ENABLED=true`；第一次再用 `LOCAL_AUTH_REGISTRATION_ENABLED=true` 注册账号，之后把注册关掉。
  想让数据库里已有的账号也能这样登录，先给它设个密码：

  ```sh
  docker compose exec tabby /manage.sh shell -c "from django.contrib.auth import get_user_model as g; u=g().objects.get(username='用户名'); u.set_password('新密码'); u.save()"
  ```

### 2.3 先在数据卷副本上演练（强烈建议）

新镜像第一次启动会跑数据库迁移；旧实例如果是由旧版本镜像建库的，建议先确认迁移能过。

```sh
docker volume create tabby-web_rehearsal
docker run --rm -v tabby-web_tabby_data:/from:ro -v tabby-web_rehearsal:/to alpine cp -a /from/. /to/
TABBY_DATA_VOLUME=tabby-web_rehearsal TABBY_PORT=9099 GATEWAY_BIND=127.0.0.1 GATEWAY_PORT=19091 \
    docker compose -p tabby-rehearsal up -d
docker compose -p tabby-rehearsal logs -f tabby      # 等迁移跑完、gunicorn 监听 80
```

浏览器打开 `http://<服务器IP>:9099/`，确认能登录、服务器列表都在。确认后：

```sh
docker compose -p tabby-rehearsal down && docker volume rm tabby-web_rehearsal
```

### 2.4 正式切换

```sh
docker ps -a --filter name=tabby-web                               # 旧的 tabby / gateway 容器叫什么
docker rm -f tabby-web-tabby-1 tabby-web-tabby-connection-gateway-1  # 数据在数据卷里，不会丢
docker compose pull
docker compose up -d
docker compose logs -f tabby
```

自检：

```sh
curl -s http://127.0.0.1:9090/api/1/versions
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:9090/mcp \
    -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'   # 401 才对
```

**回滚**：`docker compose down`，用 2.1 记下的环境变量和原镜像把旧容器起回来；如果新版本已经
改过数据库结构，再把备份解回数据卷（先另存当前数据卷）。

## 3. 全新安装

同一套文件：写好 `.env`，先建数据卷（compose 文件把它声明为 external，是为了复用已有的卷），再启动：

```sh
docker volume create tabby-web_tabby_data
docker compose up -d
docker compose exec tabby /manage.sh createsuperuser     # Django 超级用户
```

在 Tabby 桌面端的设置 → Vault 里设置保险库密码并开启配置加密（`.env` 的 `MCP_VAULT_PASSWORD` 必须与它一致），
否则 SSH 密码和私钥不会同步过来。

## 4. 创建 MCP 客户端凭据

每个 AI 客户端（或每个 agent）一个 token，用 Tabby 的**分组**限制它能看到哪些服务器：

```sh
# 只能操作「本地」分组（含子分组）里的服务器
docker compose exec tabby /manage.sh create_mcp_client agent-home --groups "本地"
# 不受限：能看到全部服务器
docker compose exec tabby /manage.sh create_mcp_client agent-all
```

命令会打印 token；同名再执行一次是更新（token 不变），加 `--disable` 可停用。
`--groups` 可以写分组名或分组 id，逗号分隔；没有分组的服务器用 `ungrouped` 表示。
调用方式：`Authorization: Bearer <token>`，POST JSON-RPC 到 `/mcp`。

## 5. 接入 mcpjungle

不同 agent 要看到不同服务器，就用不同的 token 把 tabby-web 注册成多个 MCP server：

```sh
mcpjungle register --name tabby-web-home --url http://192.168.31.5:9090/mcp --bearer-token <agent-home 的 token>
mcpjungle register --name tabby-web-all  --url http://192.168.31.5:9090/mcp --bearer-token <agent-all 的 token>
mcpjungle create mcp-client my-agent --allow "tabby-web-home"      # 打印给 agent 用的 token
```

`--url` 填 tabby-web 的地址（同一局域网内直接走内网地址，不必经过反向代理）。

## 6. 反向代理（可选）

把 9090 / 9091 直接暴露到公网不是好做法：`.env` 里设 `TABBY_BIND=127.0.0.1`、`GATEWAY_BIND=127.0.0.1`，
再用 nginx 反代。注意超时：`ssh_exec` 最长可跑 240 秒，`proxy_read_timeout` 要跟上去。

```nginx
server {
    listen 443 ssl;
    server_name tabby.example.com;
    client_max_body_size 16m;
    location / {
        proxy_pass http://127.0.0.1:9090;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 240s;
    }
}

server {
    listen 443 ssl;
    server_name tabby-gateway.example.com;
    location / {
        proxy_pass http://127.0.0.1:9091;      # WebSocket
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
    }
}
```

## 7. 日常运维

- 升级：`docker compose pull && docker compose up -d`（`mcp` 标签变了就是新版本）。
- 日志：`docker compose logs -f tabby`。
- 换 `MCP_VAULT_PASSWORD`：改 `.env` 后 `docker compose up -d`，同步过的配置会按新密码解密。
- Tabby 里改了配置（新建/删除服务器、改分组）：不用重启，下一次工具调用就是最新的。

## 8. 安全须知

- MCP token 等价于「在这些服务器上执行命令」的权限，按 root 密码的标准保管；泄露了就用
  `create_mcp_client <名字> --disable` 停用。
- tabby-web 容器持有所有服务器的凭据，并且是 SSH 连接的端点；网关只做中继，但拿着
  `GATEWAY_TOKEN` 就能让它连任意 `host:port`，所以网关端口只给反向代理或内网用。
- MCP 发起的 SSH 连接不校验目标服务器的主机密钥（`StrictHostKeyChecking=no`）。
- 保持 `DEBUG=False` 并设置 `DJANGO_SECRET_KEY`。
