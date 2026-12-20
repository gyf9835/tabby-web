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
2. 在 Linux 上对这个镜像做冒烟测试（镜像内的单元测试；真实 sshd + 真实网关下的
   密码/密钥/带口令密钥登录、文件读写、分组权限、输出截断；用管理命令签发、重加密、
   轮换、删除 token；重启容器后 token 仍然可用）；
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
- 登录方式：没有配置任何 OAuth 提供方时，网页端只有开了本地账号登录才有入口。`.env` 里设
  `LOCAL_AUTH_ENABLED=true`；第一次再用 `LOCAL_AUTH_REGISTRATION_ENABLED=true` 注册账号，之后把注册关掉。
  想让数据库里已有的账号也能这样登录，先给它设个密码：

  ```sh
  docker compose exec tabby /manage.sh shell -c "from django.contrib.auth import get_user_model as g; u=g().objects.get(username='用户名'); u.set_password('新密码'); u.save()"
  ```

保险库密码**不在** `.env` 里：每个 MCP token 自带一份它所属用户的保险库密码密文，创建 token 时输入
（见第 4 节）。旧容器环境变量里的 `MCP_VAULT_PASSWORD` 用不上了。

### 2.3 先在数据卷副本上演练（强烈建议）

新镜像第一次启动会跑数据库迁移；旧实例如果是由旧版本镜像建库的，建议先确认迁移能过。

**从带旧版 MCP server 的镜像升级时注意**：这个版本起 token 的保存方式变了（只存哈希，每个 token
自带保险库密码密文，不再有全局的 `MCP_VAULT_PASSWORD`）。迁移会清空旧的 MCP 客户端记录，
旧 token 全部作废，升级后按第 4 节重新创建。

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

在 Tabby 桌面端的设置 → Vault 里设置保险库密码并开启配置加密（创建 MCP token 时要输入这个密码），
否则 SSH 密码和私钥不会同步过来。

## 4. 创建 MCP 客户端凭据

每个 AI 客户端（或每个 agent）一个 token。token 绑定一个 Tabby 用户，并用 Tabby 的**分组**限制它能看到
哪些服务器：

```sh
# 只能操作「本地」分组（含子分组）里的服务器
docker compose exec tabby /manage.sh create_mcp_client agent-home --groups "本地" --note "家里的 agent"
# 不受限：能看到全部服务器
docker compose exec tabby /manage.sh create_mcp_client agent-all
```

命令会提示输入**该用户的保险库密码**（不回显），并当场用它解密该用户当前同步的配置：解不开、或该用户
没有已同步的加密配置，就拒绝创建。成功后打印 token——**只显示这一次**，服务器只保存它的哈希，之后
任何地方都查不到；Django admin 里也只看得到名字、备注、用户、分组和启用状态。

- 一个名字对应一个 token。同名再执行是更新分组、备注、启用状态（不问密码，token 不变），输出里会
  提醒这一点；两个 agent 要各用各的 token，就取不同的名字。
- `--groups` 写分组名或分组 id，逗号分隔；没有分组的服务器用 `ungrouped` 表示；没写的选项保持原值，
  `--groups ""` 才是取消限制。
- 实例里有多个用户时必须带 `--user <用户名>`；只有一个是可省略。已存在的客户端不能改归属，要改就删掉重建。
- `--disable` 停用；不带 `--disable` 再执行一次就恢复启用。

**在 Tabby 里改了保险库密码之后**，该用户的每个 token 都会解不开配置（工具返回里会提示），逐个重新
加密即可，token 不变：

```sh
docker compose exec tabby /manage.sh create_mcp_client agent-home --reencrypt
# 提示：先粘贴这个客户端现在的 token，再输入新的保险库密码
```

**怀疑 token 泄露**就换一个新的，旧的立即失效（提示输入保险库密码）：

```sh
docker compose exec tabby /manage.sh create_mcp_client agent-home --rotate
```

查看和删除：

```sh
docker compose exec tabby /manage.sh list_mcp_clients
docker compose exec tabby /manage.sh delete_mcp_client agent-home     # 会要求确认；脚本里加 --yes
```

脚本里使用（没有终端时，秘密从标准输入读，每样一行：先是保险库密码，`--reencrypt` 时再接现在的
token 一行）：

```sh
printf '%s\n' "$VAULT_PASSWORD" | docker compose exec -T tabby /manage.sh create_mcp_client agent-all
printf '%s\n%s\n' "$NEW_VAULT_PASSWORD" "$CURRENT_TOKEN" | docker compose exec -T tabby /manage.sh create_mcp_client agent-home --reencrypt
```

调用方式：`Authorization: Bearer <token>`，POST JSON-RPC 到 `/mcp`。Tabby 的配置同步 token
（`config_sync_token`）**不能**访问 `/mcp`。

输出限制：`ssh_exec` 和 `sftp_read` 默认最多返回 30 KB，可传 `max_bytes` 调高，最高 256 KB；被截断时
结果里带 `truncated` 和原始大小，模型可以缩小范围或调高上限再取。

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
- Tabby 里改了保险库密码：对该用户的每个 token 执行一次 `create_mcp_client <名字> --reencrypt`
  （见第 4 节），不用重启。
- Tabby 里改了配置（新建/删除服务器、改分组）：不用重启，下一次工具调用就是最新的。

## 8. 安全须知

- MCP token 等价于「在这些服务器上执行命令」的权限，按 root 密码的标准保管；泄露了就用
  `create_mcp_client <名字> --rotate` 换新的（旧的立即失效），或 `--disable` 停用。
- 服务器只保存 token 的哈希，token 本身只在创建时显示一次；丢了只能 `--rotate`。
- 每个用户的保险库密码以密文存在数据库里，密钥由 token 和数据库里的 pepper 共同派生。所以
  **数据库和某个 token 一起泄露**，等于该用户的保险库密码泄露；只泄露其中一样则解不出来。
  这是明确接受的取舍。
- 不要把 tabby-web 所在的主机放进任何 token 的分组：能登进那台机器，就等于拿到了它的全部凭据。
- tabby-web 容器持有所有服务器的凭据，并且是 SSH 连接的端点；网关只做中继，但拿着
  `GATEWAY_TOKEN` 就能让它连任意 `host:port`，所以网关端口只给反向代理或内网用。
- MCP 发起的 SSH 连接不校验目标服务器的主机密钥（`StrictHostKeyChecking=no`）。
- 保持 `DEBUG=False` 并设置 `DJANGO_SECRET_KEY`。
