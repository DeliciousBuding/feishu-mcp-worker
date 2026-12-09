# feishu-mcp-worker

把飞书官方远程 MCP（`https://mcp.feishu.cn/mcp`）包一层，作为 ChatGPT 自定义连接器的 OAuth 2.1 网关。

## 为什么需要

飞书 MCP 授权端点 `accounts.feishu.cn/open-apis/authen/v1/authorize` 只接受平台签发的 MCP 客户端，企业自建应用的 App ID 会被拒绝。MCP 传输层接受 `X-Lark-MCP-UAT` 用户令牌。本 Worker 完成 ChatGPT 侧 OAuth 2.1 + S256 PKCE、飞书令牌刷新和按需工具发现，业务调用保留上游 JSON / SSE 与 MCP 会话头。

链路：ChatGPT → Worker（OAuth 2.1 + S256 PKCE + 强一致 `AuthStateDO`）→ `https://mcp.feishu.cn/mcp`（`X-Lark-MCP-UAT`）。

## 路由

| 路径 | 用途 |
|---|---|
| `GET /healthz` | 存活检查 |
| `GET /.well-known/oauth-protected-resource` / `/mcp` | Protected Resource Metadata（RFC 9728） |
| `GET /.well-known/oauth-authorization-server` | Authorization Server Metadata（RFC 8414） |
| `POST /register` | 动态客户端注册（DCR，严格 `redirect_uri` 白名单校验） |
| `GET /authorize` | 强制 S256 PKCE + `redirect_uri` 校验，种入按事务隔离的浏览器绑定 Cookie 后 302 到飞书授权页 |
| `GET /oauth/callback` | 校验浏览器绑定 Cookie、重检策略、拉取飞书 `user_info` 绑定 owner `subject` 与 `binding_epoch`，再 302 回客户端 |
| `POST /token` | `authorization_code`（强制 S256 PKCE + 原子单用 + 重放吊销 grant） / `refresh_token`（轮换 + 重放吊销 grant） |
| `POST /revoke` | RFC 7009 令牌吊销（同步吊销所属 grant） |
| `GET /status` | 诊断用令牌状态，需 `Authorization: Bearer <MCP_API_KEY>`，不返回令牌本身 |
| `POST /admin/reset-binding` | 管理员重置单租户飞书绑定并立即使全部现有令牌失效，需 `Authorization: Bearer <MCP_API_KEY>` |
| `POST /mcp` | MCP Streamable HTTP 代理（双向透传 SSE、`mcp-session-id`、`mcp-protocol-version`）；默认仅接受 OAuth Bearer Token |

## 安全模型与存储（对齐 `@cf-mcp-kit/core` 安全不变量）

- **强一致权威存储（`AuthStateDO` Durable Object，SQLite 后端）**：客户端注册记录、待完成授权事务、owner 绑定与单调 `binding_epoch`、grant 吊销状态、授权码/刷新令牌原子单次消费、以及按预期 `binding_epoch` 条件提交的 UAT 刷新结果均在单个 Durable Object 实例内线性化执行，消除 KV 最终一致性导致的吊销延迟与并发双兑竞态。
- ChatGPT 可能在重新连接时复用旧的公开 `client_id`。首次使用时，Worker 从旧 KV 的 `client:` 记录核对原注册 ID、回调白名单和创建日期，再将注册元数据迁入 DO。有效期从原注册时间起算 90 天。用户须重新完成 OAuth。
- **单租户 Owner 锁定与重绑立即失效**：
  - 首次绑定飞书账号后锁定 `subject`（或由 `FEISHU_ALLOWED_OWNER_OPEN_IDS` 预先限制允许绑定的飞书 `open_id` 列表）；其他飞书用户发起 `/authorize` 回调会被 `403` 拒绝，不会覆盖现有 owner。
  - 同一 owner 重新授权会自动轮换 `binding_epoch`，立即使旧的 OAuth access token 与 refresh token 失效；若需更换为其他飞书账号，须由管理员先调用 `POST /admin/reset-binding`。
  - 首次新绑定或管理员重置时，会顺带清理历史遗留的 KV 单例键 `feishu_user_token`。
- **三点 Fail-Closed `redirect_uri` 白名单**：在 `/register`、`/authorize`、`/oauth/callback` 三点统一校验；支持 `ALLOWED_REDIRECT_URIS`（完整精确回调 URI 白名单，最严格）或 `ALLOWED_REDIRECT_HOSTS`（默认 `chatgpt.com,openai.com`，仅限 HTTPS 标准 443 端口，拒绝危险 scheme / userinfo / fragment / 反斜杠 / 控制字符；显式置空时 fail-closed）。
- **强制 PKCE S256 & 浏览器绑定 Cookie**：拒绝无 PKCE 或 `plain`，常量时间校验 S256；每个待授权事务使用独立 `HttpOnly; SameSite=Lax; Secure` Cookie 防 OAuth 登录 CSRF，且验证失败不会消耗合法用户的待完成事务。
- **HTML 转义与零秘钥泄露**：错误页严格 HTML 转义、固定文案 + 清洗错误码、不回显上游原始响应或凭据，并附带 `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`、`X-Frame-Options: DENY`、`Cache-Control: no-store`。

## 环境变量与 Secrets

Secrets 用 `cf workers secrets update` 配置，严禁入仓：
- `FEISHU_APP_ID`
- `FEISHU_APP_SECRET`
- `MCP_API_KEY`：仅用于 `/status` 与 `/admin/reset-binding`（`/mcp` 默认不再接受静态 key；如确需应急直连须显式配置 `ALLOW_STATIC_API_KEY_ON_MCP="true"`）

可选配置变量：
- `PUBLIC_ORIGIN`：规范公开 origin（如 `https://feishu-mcp.example.com`）
- `ALLOWED_REDIRECT_URIS`：逗号分隔的精确回调 URI 白名单（推荐生产配置为实际 ChatGPT 连接器回调 URI；优先于 `ALLOWED_REDIRECT_HOSTS`）
- `ALLOWED_REDIRECT_HOSTS`：逗号分隔的允许 HTTPS 域名（默认 `chatgpt.com,openai.com`）
- `ALLOW_LOOPBACK_REDIRECT`：设为 `"true"` 时允许本地 `http://127.0.0.1` / `localhost` 回调调试（默认关闭）
- `FEISHU_ALLOWED_OWNER_OPEN_IDS`：逗号分隔的允许绑定飞书 `open_id` 列表（推荐生产填入管理员本人 `open_id`）
- `LARK_ALLOWED_TOOLS`：用逗号分隔的飞书原名收窄已登记的 17 个动作。省略时使用默认集合，显式空字符串关闭全部业务动作。

默认目录最多 7 个入口。文档搜索、读取和机器人发消息、读回复保留原名。其余只读动作通过 `search_feishu_tools` 找到名称和当前参数，再用 `call_feishu_read` 调用。创建、编辑文档和添加评论通过 `call_feishu_write` 调用。详见[工具发现与验收](docs/tool-discovery.md)。

## 与 `@cf-mcp-kit/core` 的对齐路径

Worker 独立实现 OAuth 桥接，打包 `@cfworker/json-schema` 校验间接读操作的上游参数定义。2026-11-29 核对时，npm 公共 registry 对 `@cf-mcp-kit/core` 返回 404，GitHub Release 已提供可安装的 v0.1.1 tarball。[v0.1.1 发布包](https://github.com/DeliciousBuding/cf-mcp-kit/releases/tag/v0.1.1)

用该发布包的 `createMcpProxyHandler` 和模拟上游实测，请求端 `mcp-protocol-version`、响应端 `mcp-session-id` 和 SSE 内容均能透传，上游返回的 `mcp-protocol-version` 在下游响应中缺失。本仓回归用例要求双向保留该头。迁移预演应先验证这项契约，并保留飞书 `exchange` / `user_info`、owner 绑定和 `AuthStateDO` 的撤销检查。工具发现方案可以独立评估。

2026-12-06 复核结论：保持独立实现，不迁移。套件的同步身份门、`get` / `put` / `delete` / `consumeOnce` 存储接口、代理响应侧缺 `mcp-protocol-version`、无 `tools/list` 拦截点，都承载不了本仓的上游 OAuth 桥、owner `binding_epoch` 与 `AuthStateDO` 的多键线性化；套件的目标场景是其他自建单操作者 Worker。

## 本地离线测试

```powershell
pnpm install --frozen-lockfile
pnpm test
pnpm run deploy:dry
```

## 部署与回滚命令（cf 1.0）

Worker 定义在 `cloudflare.config.ts`，打包由 `vite.config.ts` 里的 Cloudflare Vite plugin 2.0 完成；`wrangler.toml` 在生产切换验证完成前保留，不再是部署入口。

| 动作 | 命令 |
|---|---|
| 本地开发 | `pnpm run dev`（`cf dev`） |
| 仅构建 | `pnpm run build`（`cf build`） |
| 部署前预检 | `pnpm run deploy:dry` 与 `pnpm run triggers:dry` |
| 生产部署 | `pnpm run deploy`（`ops-cli cloudflare cf --execute -- deploy`） |
| 版本列表 | `ops-cli cloudflare cf -- workers versions list --worker feishu-mcp` |
| 部署历史 | `ops-cli cloudflare cf -- workers deployments list --worker feishu-mcp` |
| 回滚到指定版本 | `ops-cli cloudflare cf --execute -- workers deployments create --worker feishu-mcp --strategy percentage --versions '[{"version_id":"<VERSION_ID>","percentage":100}]'` |
| 写入 secret | `printf '%s' "$VALUE" \| ops-cli cloudflare cf --execute -- workers secrets update <SECRET_NAME> --worker feishu-mcp --type secret_text` |

Secrets 在 `cloudflare.config.ts` 里用 `bindings.secret()` 声明，部署不需要 `--secrets-file`，现役 secret 保持不变。

## 生产切换与回滚 Runbook

从旧 KV 版首次迁入 `AuthStateDO` 时，现有 ChatGPT 连接器需要重新授权一次。后续沿用同一 DO 绑定的发布可以通过 `/status` 和一次只读调用复核现有授权。

### 切换步骤
1. 确认 `cloudflare.config.ts` 的自定义域名和 KV namespace 已指向你自己的 Cloudflare 资源，生产环境变量/Secrets 已就绪（强烈建议额外配置 `FEISHU_ALLOWED_OWNER_OPEN_IDS` 与精确 `ALLOWED_REDIRECT_URIS`）。
2. 在目标 Cloudflare 账号下执行部署（含 `AuthStateDO` v1 SQLite 迁移）：
   ```powershell
   pnpm run deploy
   ```
3. 验证 `/healthz` 返回 `200`，再带 `MCP_API_KEY` 查询 `/status`。首次迁移且尚未绑定时会返回 `authorized: false`。
4. 需要重新授权时，在 ChatGPT 插件设置中打开你的飞书连接器，在原账户的操作菜单选择「重新连接」，使用管理员本人飞书账号确认授权。首次绑定会锁定 owner，并清理旧 KV `feishu_user_token`。
5. 复核 `/status` 返回 `authorized: true`、`refreshTokenPresent: true` 与 `subject`。在 ChatGPT 刷新工具目录，用新会话直接调用 `search-doc`，再搜索 `get-user` 并经 `call_feishu_read` 查询本人。

### 回滚步骤
- **严禁直接切回旧代码并继续挂载原 `TOKENS` KV**：旧版代码在 `TOKENS` KV 中按 `token:`/`refresh:`（不绑定 owner/epoch）鉴权，直接复用旧 KV 会让切换前仍在有效期内的旧 OAuth 凭据在重新授权后重新生效。
- 如确实需要回滚到旧版代码：
  1. 先在 Cloudflare 账号下新建一个**全新的空 KV namespace**（不要复用原 KV namespace，并将旧 KV 彻底清空或删除以清除历史 `token:`/`refresh:`/`client:`/`feishu_user_token`）；
  2. 将旧版 `wrangler.toml` 的 `TOKENS` 指向该全新空 KV（注意若已执行过 `AuthStateDO` 的 `new_sqlite_classes` 迁移，需按 Cloudflare Durable Objects 迁移规范处理迁移标签），再执行 `wrangler deploy`（旧代码仍走保留的 Wrangler 配置）；
  3. 在 ChatGPT 连接器中重新注册并重新授权。
- 如仅需更换绑定飞书账号或应急吊销全部令牌（无需回滚代码）：调用 `POST /admin/reset-binding`（带 `Authorization: Bearer <MCP_API_KEY>`），确认返回 `ok: true` 且 `legacyKvCleaned: true`（若返回 500 可幂等重试），再在 ChatGPT 重新授权。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。
