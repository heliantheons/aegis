# OPAQUE 无明文密码认证与重置设计

Aegis 全量采用 **OPAQUE（RFC 9807）** 作为密码认证与设置/重置协议，取代传统的明文传输 + `bcrypt` 哈希方案。整个登录与设密/改密链路中，明文密码不会出现在网络报文、网关日志、Aegis 进程内存或 Hermes 数据库中。

## 1. 密码套件与跨端选型

| 维度 | 选型 |
|------|------|
| 协议标准 | RFC 9807（Asymmetric PAKE） |
| 密码套件 | `OPAQUE-Ristretto255-SHA512` + `Argon2id`（64 MiB、t=3、p=4，固定零盐 16B、输出 64B） |
| Server Identity | `aegis` |
| Wire 编码 | Base64URL（无填充） |
| 服务端实现（Go） | `github.com/bytemare/opaque` |
| 客户端实现（Browser / TS） | `@serenity-kit/opaque`（基于 `facebook/opaque-ke`） |

## 2. 密钥管理与凭证存储

Go 服务端通过独立模块 `common/crypto/password` 调用 OPAQUE，使用 `common/crypto/kdf` 派生密钥，并使用 `common/crypto/symmetric` 密封短期状态。Aegis 仍负责用途标签、凭证版本、AuthFlow、会话消费和存储。拆分不改变密钥材料、存储格式或线协议。

- **服务端密钥材料**：从独立 `opaque.master-key`（或部署注入的 `AEGIS_OPAQUE_MASTER_KEY`）提供的 48 字节 Seed 经 HKDF-SHA512 域隔离派生，不与 SSO 共用密钥：
  - `aegis-opaque-ake-sk-v1` → Ristretto255 服务端静态密钥对（`PrivateKey` / `PublicKeyBytes`）
  - `aegis-opaque-oprf-seed-v1` → 64 字节 `OPRFGlobalSeed`
- **生成与部署**：全新环境由 workspace `environment/initialize.py` 写入 `environment/services/aegis.toml` 的 `[opaque] master-key`；生产通过私有 GitOps 仓库的 SOPS Secret `aegis-opaque` 注入 `AEGIS_OPAQUE_MASTER_KEY`。所有副本使用同一密钥，缺失或格式错误在启动时拒绝运行。
- **密钥生命周期**：密钥必须持久化备份，不得在重启、扩容或初始化时重新生成；更换主密钥会改变 AKE/OPRF 密钥，使已有 OPAQUE 密码记录失效。已有环境若曾使用 SSO 回退派生，迁移时必须显式保留原 Seed，不能直接换成新随机 Seed。
- **凭证持久化**：存储在 Hermes `t_user_credential`（`type = "password"`，`credential_id = "password:<openid>"`），`secret` 字段保存 JSON `{"suite":"OPAQUE-Ristretto255-SHA512-Argon2id-m65536-t3-p4-v1","record":"<base64url>"}`。
- **离线攻击边界**：仅泄露密码记录数据库而未泄露 OPRF Seed 时，不能直接离线验证候选密码；记录和 OPRF Seed 同时泄露后仍可进行逐用户离线字典攻击，Argon2id 用于增加攻击成本。Envelope 是 nonce + HMAC 认证标签，客户端私钥由密码派生恢复，并非 AES 加密私钥。
- **防用户枚举**：账号不存在、禁用或未设置密码时使用随机伪记录返回同长度 KE2，KE3 最终统一拒绝；上游故障和损坏的持久化记录必须返回系统错误，不能伪装成不存在。该设计不声称整条链路已达到严格时序不可区分。

## 3. 设置 / 重置密码（统一两步入口）

已登录（Iris `/u/s`）与未登录（`/reset-password`）统一走 `POST /api/password` + `POST /api/password/:uid`：

1. 先通过 `POST /api/challenge` → `POST /api/challenge/:cid`（`type = "reset_password"`）完成邮箱验证码或 TOTP 校验，签发一次性 `ChallengeToken`（Redis JTI 原子消费）。
2. `POST /api/password`：
   - Header：`X-Challenge-Token`（必填）；已登录态附带 `Authorization: Bearer <UAT>`（服务端额外校验 `ChallengeToken.sub` 必须归属当前用户）。
   - Body：`{ "registration_request": "<base64url>" }`
   - 服务端原子消费 `ChallengeToken` JTI，执行 OPRF 盲化评估并在 Redis 写入 60s 一次性会话 `auth:opaque:reg:<uid>`，返回 `{ "uid", "registration_response" }`。
3. `POST /api/password/:uid`：
   - Body：`{ "registration_record": "<base64url>" }`
   - 服务端原子消费 `auth:opaque:reg:<uid>`，校验并 upsert `t_user_credential`（`type = "password"`），失效用户本地缓存，返回 `{ "success": true }`。

## 4. 密码登录（复用两步 IDP 仪式）

1. `POST /api/idps`：`{ "connection": "user|staff", "strategy": "password", "params": { "principal": "<identifier>", "ke1": "<base64url>" } }`
   - 返回 `{ "connection", "options": { "ke2": "<base64url>" } }`；在 Redis 按当前 Flow 单槽覆写 60s 一次性状态 `auth:opaque:login:<flow_id>`，绑定 AuthFlow、connection 和规范化 principal。`flow_id` 由服务端当前 `auth-session` 获取，不由请求参数指定；同一 Flow 下新发起的 KE1 直接覆盖前一次未消费状态，避免单会话写放大。
2. `POST /api/login`：`{ "connection": "user|staff", "strategy": "password", "principal": "<identifier>", "proof": "<ke3 base64url>" }`
   - 原子消费当前 Flow 下的会话并验证 KE3。其他 Flow 无法消费该状态；同 Flow 的错误账号、连接或证明只消耗一次机会。账号标识只去掉首尾空白，保留大小写；Hermes 查询、限流和 KE1/KE3 会话绑定使用同一匹配规则。
   - Redis 中 `expected_client_mac` 使用 `common/crypto/symmetric` AES-256-GCM 密封，独立 HKDF label 为 `aegis-opaque-session-mac-v1`，AAD 绑定全部会话元数据。不得下发或记录该 MAC；Redis 只读泄露不会直接提供这次 KE3。解封失败作为服务器状态损坏处理。
   - 错误密码、空/无效 KE3 和伪记录统一是认证失败，由登录访问控制层计数；Redis/Hermes 等系统故障不计用户失败。
   - `/api/idps` 在用户查询与 OPRF 运算前调用已有的[登录限流](login-rate-limits.md)检查；OPAQUE 握手实现不保存限流计数，也不定义限流策略。

## 5. 客户端参数与互操作验证

浏览器采用 `@serenity-kit/opaque` 的 `memory-constrained` 参数，避免原 `rfc-recommended` 接近 2 GiB 的内存消耗。注册和登录参数固定一致；已使用原参数生成的记录需重新设置密码，不能无提示切换或自动尝试不同参数。AKE Context 当前为空，Server Identity 固定为 `aegis`。

Go 回归使用相同 Argon2id 参数；跨语言验证直接执行 Pallas 的 `src/utils/opaque.ts`（Rust/WASM 客户端）与 Aegis OPAQUE Service（Go 服务端）：

```bash
cd ../pallas
node --experimental-strip-types scripts/test-opaque-interop.ts /path/to/aegis
```

覆盖注册、正确/错误密码、伪用户、AuthFlow 绑定与 KE3 重放。测试只使用内存凭证/会话和固定测试 Seed，不读取部署密钥，不证明已经完成完整密码学审计。
