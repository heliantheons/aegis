# 访问控制与限流

`internal/accessctl` 是 Aegis 领域层的统一访问控制入口，基于 `github.com/heliantheons/common/accessctl` 的泛型位标志管理器构建，收敛登录与 Challenge 的频率限流、失败计数与动态人机验证策略。业务编排层（`internal/authenticate`、`internal/challenge`、`auth`）均通过 `internal/accessctl.Manager` 调用，不直接访问 `common/throttle` 或拼接 Redis 计数键。

## 动作位标志（`accessctl.Action`）

| 位标志 | 值 | 语义 |
|--------|----|------|
| `Allowed` | `0` | 放行 |
| `Captcha` | `1` (`1 << 0`) | 触发人机验证前置条件 |
| `RateLimited` | `2` (`1 << 1`) | 触发频率限流或失败锁定（返回 `429` + `retry_after`） |

同一窗口内可按位 `|` 聚合多个状态（如失败 5 次同时命中 `Captcha | RateLimited`），上层优先处理 `RateLimited`，未锁定时再处理 `Captcha`。

## 配置（`[ac.login]` / `[ac.challenge]`）

策略按 `ac.<scope>.<target>.<field>` → `ac.<scope>.<field>` → 内置默认值解析：

- `[ac.login]`：默认 `window = "30m"`、`captcha = 3`、`lock = 5`、`rate = { "1m" = 10, "1h" = 60 }`、`ip = { "1m" = 30, "1h" = 300 }`。
- `[ac.challenge]`：默认 `window = "30m"`、`captcha = 3`、`lock = 5`、`rate = { "1m" = 1, "1h" = 10, "24h" = 20 }`、`ip = { "1m" = 5, "1h" = 50 }`；`email-code` / `sms-code` / `tg-code` 默认 `captcha = 0`（发起前始终要求人机验证）。
- `captcha = 0` 表示始终触发，`captcha < 0` 关闭；`lock <= 0` 关闭失败锁定。

## 行为与安全约束

- **隔离与脱敏**：登录计数按应用、连接与账号隔离（`ac:login:fail:` / `ac:login:rate:` / `ac:login:ip:`），密码账号仅去除首尾空白并保留大小写；Challenge 按 `audience:type:channel_type:sha256(channel)` 隔离（`ac:ch:fail:` / `ac:ch:rate:` / `ac:ch:ip:`）。原始账号、渠道目标与客户端 IP 仅以 SHA-256 摘要进入 Redis key。
- **动态人机验证与重置**：登录或 Challenge 仅在凭证/验证码校验拒绝时记失败（不把系统故障或参数错误记作凭证失败），认证成功后重置对应失败计数；登录达 `captcha` 阈值时动态挂载 `captcha` 前置并返回 `300 ?actions=captcha`，认证失败后会重置本次 `captcha.Verified` 状态。
- **Fail-Closed 与原子预检**：存储读写失败（含超时）返回 `500` 中止请求，不做静默放行；多维度频率限流通过单次 `ProbeRate` 先全量预检再记录，避免后一维度被拒时误扣前一维度配额。
