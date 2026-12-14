# Aegis 关系图与按位分发权限引擎设计

> 状态：Draft（架构方案整理中，待细化确认后分期落地）

本文档定义 Heliantheon 新一代权限鉴权体系：以 **`Relation`（关系）+ `Policy`（访问策略）** 为唯一核心抽象，结合**内存有向图、权限段级压缩前缀树、按位分发（Bitmask）、`context` 业务桥接与 `List` 参数下推**，统一承载 `Check`、`BatchCheck` 与 `List` 三类鉴权原语。

---

## 1. 背景与现网问题

现有鉴权实现分散在 `hermes`（`t_relationship`）、`aegis`（`POST /api/check`）与 `aegis-go`（`Manager.Check` / `guard/requirement`），存在以下结构性缺口：

1. **SDK 与服务端协议脱节**：`aegis-go` 发送单数 `relation` 并期望 `{ allowed: bool }`，而 `aegis` 的 `/api/check` 要求复数 `relations: []string` 并返回 `{ results: map[string]bool }`；且服务端忽略 `subject_type`，硬编码按 `user` 查询。
2. **单跳平表扫描，不是完整图模型**：`CheckRelations` 直接全量拉取某用户在某 `service_id` 下的记录做字符串匹配，不支持组展开、嵌套组、层级透传，也未过滤 `expires_at`。
3. **缺少权限传递与角色解耦**：关系里混用了 `owner` / `editor` / `viewer` 等权限角色语义，缺少将“客观关系”与“访问策略”解耦的统一机制，也无法跨服务/跨应用共享事实关系图。
4. **原语不完整**：仅有单次 `Check`，缺失 `BatchCheck`（按位并行分发）和 `List`（下推参数过滤）。业务服务因此被迫停留在 `service:<aud>#admin` 的粗粒度路由守卫上；`aegis-go` 的 `AnyOf`/`AllOf` 只能并发发起 $N$ 次 HTTP 请求。
5. **每次校验穿透数据库**：没有内存预热图快照和事件驱动刷新，无法支撑高频细粒度鉴权。

---

## 2. 核心设计原则

1. **只有 `Relation` + `Policy`，不引入多余概念**：
   - **`Relation`**：实体之间的客观关系与层级透传（事实层）；
   - **`Policy`**：单条声明式访问策略记录，提前预热进内存并编译为位图。
2. **策略只能在边上，节点可以是权限**：
   - 节点保持纯粹，无先验 `subject` / `object` 阶级之分——人、组、关系集合、域、应用、服务、权限本身都可以是图中的节点；
   - 策略只挂在边上，决定从关系到权限（或策略之间）的传递通路。
3. **零表达式 DSL，一切归约为“传递 + 可达性”**：
   - 权限节点构成按段压缩前缀树（Radix Trie），天然支持向下传递；
   - 关系与权限沿图向下按位携带透传；
   - 鉴权判定不需要复杂表达式求值器，本质上就是按位传递与图可达性查询。
4. **不写死固定等级大小，权限大小由位图覆盖决定**：
   - 不预设 `admin > developer` 之类的等级数字；`developer` 可以在开发类权限（如 `app/code/*`）上拥有比 `admin` 更大的权限，也可以通过策略引用显式继承另一条策略的全部权限位。
5. **`context` 桥接业务明细，`List` 纯走下推参数**：
   - 权限库只存核心稳态关系，不灌入业务库的百万级明细表；
   - `Check` / `BatchCheck` 时，业务方通过 `context` 动态传入当前资源的归属/关联关系，临时叠加在内存图上让通路走下去；
   - `List` 时，绝不把业务表全量拉出来过滤，也不吐海量 ID 拼 `IN`，而是反查预热图返回轻量下推参数，交给业务 SQL 走原生索引和游标分页。
6. **打破“单应用孤岛”**：
   - 关系图跨域、跨服务统一预热；用户可达权限与调用方应用能力边界可直接通过按位交集（`userMask & appMask`）统一约束。

---

## 3. 符号与语义约定

所有存储、预热结构、API 与调试信息统一使用正交符号，不混用、不拆列拼接：

| 符号 | 语义 | 示例 |
| --- | --- | --- |
| `:` | 实体节点标识（直接存单列，不拆 `type` + `id`） | `user:u1`、`group:dev`、`domain:platform`、`app:atlas` |
| `#` | 关系集合主体（将某节点上的关系集合本身作为起点） | `group:dev#member` |
| `/` | 权限前缀树路径分隔（段级边界，天然向下传递） | `domain/application/create`、`app/code/debug` |
| `@` | **严格只引用 `t_policy` 中的策略**（绝不作介词或主体分隔符） | `@domain_developer`、`@app_developer`、`@domain_admin` |
| `*` | 层级全位透传关系（从上到下携带位图原样传递） | `domain:platform -*-> app:atlas` |

---

## 4. 存储层设计（PostgreSQL 18 / Hermes）

仅维护两张核心表，无多余拆列，存进去的值直接原样加载进内存图。

### 4.1 策略表 `t_policy`

一条记录定义一个命名策略；`allow` / `deny` 存放权限前缀树路径，或通过 `@<name>` 引用其他策略以表达包含/继承关系。

```sql
CREATE TABLE IF NOT EXISTS t_policy (
    _id         BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        TEXT         NOT NULL UNIQUE CHECK (
        char_length(name) > 0
        AND name NOT LIKE '@%'
        AND name NOT LIKE '%/%'
    ),
    allow       TEXT[]       NOT NULL DEFAULT '{}',
    deny        TEXT[]       NOT NULL DEFAULT '{}',
    description TEXT         DEFAULT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE  t_policy       IS '访问策略定义（单条记录，启动全量预热编译为权限前缀树与位图）';
COMMENT ON COLUMN t_policy.name  IS '策略唯一名，供关系边或其他策略通过 @<name> 引用';
COMMENT ON COLUMN t_policy.allow IS '允许到达的权限前缀路径或 @<policy> 引用，如 {domain/application/create, app/code}';
COMMENT ON COLUMN t_policy.deny  IS '显式拒绝的权限前缀路径或 @<policy> 引用（按 allowMask &^ denyMask 结算）';
```

### 4.2 关系表 `t_relationship`

存储实体之间的客观关系、层级透传（`*`）以及边上的策略引用（`@<name>`）。

```sql
CREATE TABLE IF NOT EXISTS t_relationship (
    _id         BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    entity      TEXT         NOT NULL CHECK (char_length(entity) > 0),
    relation    TEXT         NOT NULL CHECK (char_length(relation) > 0),
    target      TEXT         NOT NULL CHECK (char_length(target) > 0),
    expires_at  TIMESTAMPTZ  DEFAULT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT uk_relationship UNIQUE (entity, relation, target)
);

COMMENT ON TABLE  t_relationship            IS '关系图数据（客观关系传递 + 边上 @policy 引用）';
COMMENT ON COLUMN t_relationship.entity     IS '起点节点：user:u1 / group:dev#member / domain:platform';
COMMENT ON COLUMN t_relationship.relation   IS '关系或策略边：member / *（透传）/ @domain_developer 等';
COMMENT ON COLUMN t_relationship.target     IS '终点节点：group:dev / domain:platform / app:atlas 等';
COMMENT ON COLUMN t_relationship.expires_at IS '过期时间（NULL=永不过期）';

-- 正向遍历（覆盖索引，支持 Index-Only Scan）
CREATE INDEX idx_relationship_forward
    ON t_relationship (entity, relation)
    INCLUDE (target, expires_at);

-- 反向遍历（覆盖索引，用于反向查协作者 / 谁是某资源的开发者）
CREATE INDEX idx_relationship_reverse
    ON t_relationship (target, relation)
    INCLUDE (entity, expires_at);

-- 仅索引带 TTL 的记录，便于定时清理过期边
CREATE INDEX idx_relationship_expires_at
    ON t_relationship (expires_at)
    WHERE expires_at IS NOT NULL;
```

### 4.3 示例数据

围绕「`domain:platform` 下的开发与管理 + 单应用开发者 + 层级透传」：

```sql
-- 1. 策略：单条记录定义清晰权限范围；无需写死 admin > developer 等级
INSERT INTO t_policy (name, allow, deny, description) VALUES
    ('domain_developer', ARRAY['domain/application/create', 'app/code'], '{}', '域开发者：可创建应用并开发域下应用'),
    ('app_developer',    ARRAY['app/code'],                              '{}', '单应用开发者：仅开发指定应用，不可在域下新建应用'),
    ('domain_admin',     ARRAY['domain/application/create', 'domain/delete'], '{}', '域管理员：可创建应用、管理与删除域'),
    ('suspended',        '{}', ARRAY['domain', 'app'], '封禁策略：覆盖整个 domain 与 app 权限子树');
    -- 若需让 developer 严格涵盖 admin 的全部权限，可在 allow 中直接包含 '@domain_admin'

-- 2. 关系：全部从上到下表达，策略只在边上
INSERT INTO t_relationship (entity, relation, target) VALUES
    ('user:u1',          'member',            'group:dev'),
    ('group:dev#member', '@domain_developer', 'domain:platform'),
    ('user:u3',          '@domain_admin',     'domain:platform'),
    ('user:u2',          '@app_developer',    'app:atlas'),
    ('domain:platform',  '*',                 'app:atlas'); -- 稳态层级可落库；动态业务资源通过 context 传入
```

行为验证：
- **`user:u1`**（域开发者）：在 `domain:platform` 拿到 `@domain_developer` → 可达 `domain/application/create`；沿 `domain:platform -*-> app:atlas` 向下按位透传 → 在 `app:atlas` 同样可达 `app/code/*`。
- **`user:u2`**（单应用开发者）：仅连到 `app:atlas` → 在 `app:atlas` 可达 `app/code/*`；未连到 `domain:platform` → 无法在域下创建新应用，也不影响同域的 `app:pallas`。
- **`user:u3`**（域管理员）：在 `domain:platform` 可达 `domain/application/create` 与 `domain/delete`；但策略未授予 `app/code`，因此在 `app/code/debug` 上 **`developer` 的权限大于 `admin`**。

---

## 5. 内存预热引擎设计（Aegis `internal/authz`）

### 5.1 无锁 RCU 快照

Aegis 启动时从 Hermes 全量读取未过期 `t_relationship` 与 `t_policy`，在内存中构建不可变 `Snapshot`，通过 `atomic.Pointer[Snapshot]` 提供完全无锁的微秒级读取；Hermes 发生写入时经 **Keryx** 发布变更事件，Aegis 后台异步重建新快照并原子替换（辅以低频版本对账防止丢消息）。

```go
type NodeID uint32

type Snapshot struct {
    Version uint64

    // 1. 节点字符串整数化（热路径零字符串分配与哈希）
    Nodes map[string]NodeID

    // 2. 权限按段压缩前缀树（Radix Trie）
    //    - 每个权限节点分配稳定 bit 索引
    //    - 内部前缀节点预计算 SubtreeMask（孩子所有 bit 的按位或）
    //    - 预编号 DFS 欧拉序 [Tin, Tout]，支持 O(1) 祖先/子树包含判定
    PermTrie *PermRadixTrie

    // 3. 预编译策略位图表（已展开 @ 引用并完成环检测）
    //    name -> { AllowMask, DenyMask }
    Policies map[string]PolicyBits

    // 4. 关系图双向邻接表（正向 Check/BatchCheck，反向 List/审计）
    AdjOut [][]RelEdge
    AdjIn  [][]RelEdge
}

type PolicyBits struct {
    Allow BitSet // 单域 <= 64 权限可直接内联 uint64，超 64 自动用 []uint64
    Deny  BitSet
}

type RelEdge struct {
    Peer      NodeID
    Kind      EdgeKind   // EdgeRelation（普通传递）| EdgePolicy（挂 @policy）| EdgePropagate（* 或受控位透传）
    GateRel   uint16     // 非 0 表示 #member 这类关系集合门控
    Policy    PolicyBits // Kind == EdgePolicy 时预绑定该策略编译后的位图
    PropMask  BitSet     // Kind == EdgePropagate 时的透传掩码（* 即全 1 掩码）
    ExpiresAt int64      // Unix 秒，0=永不过期；遍历时实时比对 now
}
```

### 5.2 按位传递与防环

1. **按位携带透传（不丢身份与权限）**：
   节点传递时不传布尔值，而是携带当前已获得的位图 `(allow, deny)` 沿边传播：
   - 经过普通关系边（如 `user:u1 --member--> group:dev`）：传递成员身份，触发 `group:dev#member` 门控边；
   - 经过 `@policy` 边：把该策略编译好的 `(Policy.Allow, Policy.Deny)` 合并进当前落点节点的位图；
   - 经过 `-*->` 或受控透传边（包括业务在 `context` 中传入的临时桥接边）：
     ```go
     childAllow |= parentAllow & edge.PropMask
     childDeny  |= parentDeny  & edge.PropMask
     ```
2. **按位去重 + 天然断环**：
   遍历状态不记录简单的 `visited[node] bool`，而是记录 `seenAllow[node]` / `seenDeny[node]`：
   ```go
   newAllow := incomingAllow &^ seenAllow[node]
   newDeny  := incomingDeny  &^ seenDeny[node]
   if newAllow == 0 && newDeny == 0 {
       continue // 这批权限位已经在此节点传播过，天然防环且不遗漏多路径新权限
   }
   seenAllow[node] |= newAllow
   seenDeny[node]  |= newDeny
   ```
   同时设置最大跳数 `maxDepth`（默认 `16`），防止恶意深图或异常环。
3. **最终结算**：
   目标节点上的有效位图为 `effective = allow &^ deny`；若请求同时携带调用方应用 `@app`，则进一步与该应用对服务的能力位图求交集：`effective &= appCapMask`。

---

## 6. 三大鉴权原语与 `context` / 下推设计

`Check` / `BatchCheck` 与 `List` 形成完美镜像：前者由业务通过 `context` 把当前资源的关联关系“接上桥”，后者由引擎把预热图走到的“接棒边界”作为下推参数交还给业务 SQL。

```text
          [Aegis 预热内存图]                               [业务侧]
Check:    user:u1 ─▶ group:dev ─▶ domain:platform  ═══▶  app:atlas（由业务通过 context 临时桥接）
List:     user:u1 ─▶ group:dev ─▶ [domain:platform] ──▶  下推参数给业务 SQL：WHERE domain_id IN (...)
```

### 6.1 `Check` — 单点可达性查询

`POST /api/authz/check`（使用服务 CT 认证）

```json
{
  "actor": "user:u1",
  "app": "app:atlas",
  "permission": "app/code/debug",
  "target": "app:atlas",
  "context": [
    { "entity": "domain:platform", "relation": "*", "target": "app:atlas" }
  ]
}
```

- `context`（可选）：业务提供的临时桥接关系数组，仅在本次请求内存中作为只读 overlay 叠加在 `Snapshot` 之上（不写库、不影响其他请求）。
- 返回：`{ "allowed": true }`；任何网络/超时/内部错误在 SDK 层一律 fail-closed（403）。

### 6.2 `BatchCheck` — 按位并行分发

`POST /api/authz/batch-check`

```json
{
  "actor": "user:u1",
  "app": "app:atlas",
  "context": [
    { "entity": "domain:platform", "relation": "*", "target": "app:atlas" }
  ],
  "items": [
    { "permission": "domain/application/create", "target": "domain:platform" },
    { "permission": "domain/delete",             "target": "domain:platform" },
    { "permission": "app/code/debug",            "target": "app:atlas" },
    { "permission": "app/code/deploy",           "target": "app:atlas" }
  ]
}
```

执行优化：
1. **同 `(actor, app, context)` 只展开一次关系闭包**；
2. **同 `target` 多 `permission` 折叠为单次 `reqMask` 位与**；
3. **跨多个 `target` 按 64 条切块（`uint64` query mask）**：遍历前沿节点携带活跃查询位向量 `activeQueryBits`，命中目标后立刻 `allowedBits |= hitBits; pendingBits &^= hitBits` 按位短路，`pendingBits == 0` 时提前终止；
4. 结束时按位写回：`results[i] = (allowedBits & (1 << i)) != 0`；
5. **`aegis-go` 联动**：`guard/requirement` 的 `AnyOf` / `AllOf` / `Not` 在 Enforce 时先判定本地零成本条件（`User` / `Factor`），将剩余所有 `Relation` / 权限校验合并为 **1 次 `BatchCheck`**，拿回位结果后本地求布尔树。

### 6.3 `List`（`ResolveScope`）— 纯下推参数

`POST /api/authz/scope`

```json
{
  "actor": "user:u1",
  "app": "app:atlas",
  "permission": "domain/application/read",
  "target_prefixes": ["domain:", "app:"],
  "context": []
}
```

执行流程：
1. 在 `PermTrie` 中定位目标权限节点 `domain/application/read` 及其全部祖先节点（`domain/application`、`domain`），拿到能覆盖该权限位的策略集合；
2. 从 `actor` 在内存图（+ 可选 `context`）上展开可达的节点及各自有效位图 `(allow &^ deny)`，筛选出命中目标权限位的边界节点；
3. 按下推形态返回轻量 `Scope`：

```json
{
  "mode": "scoped",
  "allow": {
    "domain:": ["platform", "consumer"],
    "app:":    ["atlas"]
  },
  "deny": {
    "app:":    ["legacy-disabled"]
  }
}
```

- `mode = "none"`：主体无任何可达路径（或被全局 `deny` 覆盖），业务层**直接返回空列表，不查询数据库**；
- `mode = "all"`：主体命中全局根节点，业务层仅需附加 `deny` 排除条件（无 `deny` 时零附加 `WHERE`）；
- `mode = "scoped"`：`aegis-go` 提供轻量 Binder，将前缀映射到业务表字段（如 `domain: -> domain_id`、`app: -> app_id`），拼出走 B-Tree 索引的原生 SQL `WHERE` 子句，无缝兼容现有 `common/filter` 和 `pagination.CursorPaginate`。

---

## 7. 安全边界与一致性

- **服务鉴权隔离**：`/api/authz/*` 由 Aegis 校验调用方 CT（ClientToken），确保仅受信任服务可发起鉴权查询。
- **Fail-Closed**：快照未就绪、网络异常、超时或内部错误时一律拒绝放行。
- **TTL 实时生效**：预热查询过滤已过期边；内存遍历时再次校验 `edge.ExpiresAt > now`，避免在两次快照刷新窗口内误放行已过期授权。
- **循环引用防护**：`t_policy` 预热编译期执行拓扑排序检测 `@` 环，检测到非法环拒绝切换新快照并告警，保留上一版可用快照。
- **事件刷新契约**：Hermes 变更 `t_relationship` / `t_policy` 后，按 `.agents/skills/eventing-harness` 规范通过 Keryx 发布领域事件（如 `com.heliantheons.authz.changed`）触发 Aegis 快照重建。

---

## 8. 演进与分期落地计划

1. **Phase 1 — Hermes 存储与事件基座**
   - 迁移/落地 `t_relationship` 与 `t_policy` 表结构及覆盖索引；
   - 提供内部 gRPC 全量预热读取接口与管理 API；
   - 按 `eventing-harness` 提交事件提案，在写路径发布变更事件至 Keryx。
2. **Phase 2 — Aegis 内存权限引擎**
   - 新增 `internal/authz`（`PermRadixTrie`、`Snapshot`、`BitEngine`、Keryx 刷新监听与定时对账）；
   - 上线 `POST /api/authz/{check,batch-check,scope}`，对齐并逐步下线旧 `/api/check`。
3. **Phase 3 — `aegis-go` SDK 升级**
   - 修复当前断裂的 `Manager.Check` 协议，补齐 `BatchCheck`、`ResolveScope` 与 `context` 支持；
   - 升级 `guard/requirement` 组合器将多条权限条件折叠为单次 `BatchCheck`；
   - 提供 `Scope` → `common/filter` / GORM 下推 Binder。
4. **Phase 4 — 业务服务与 Atlas 接入**
   - `hermes`、`chaos`、`ambrosia` 列表接口接入 `ResolveScope` 下推与 `context` 细粒度 `Check`；
   - Atlas 管理面补齐 `t_policy` 配置与关系图谱可达性排错视图；
   - 文档定稿合入后同步补充 `design-docs/README.md` 索引。

---

## 9. 待细化的开放问题（Open Questions）

- [ ] **策略隔离粒度**：`t_policy.name` 是全局唯一并靠命名空间约定（如 `hermes:domain_developer`），还是显式增加 `service_id` 归属列用于管理面筛选？
- [ ] **位图宽度策略**：权限节点数超过 64 时，是采用固定宽位数组（如 `[4]uint64` 支持 256 个权限节点，零堆分配）还是动态 `[]uint64` / Roaring Bitmap？
- [ ] **关系与策略解耦细节**：同一实体关系（如 `developer`）在不同资源类型上触发不同策略时，是像示例那样用不同策略名（`@domain_developer` vs `@app_developer`），还是希望在关系边上统一写 `developer`、由 `t_policy` 决定哪些节点前缀可触发？
- [ ] **`context` 形态扩展**：`context` 是否仅需支持临时关系三元组 `{ entity, relation, target }`，还是也要支持轻量动态属性（如 `owner_id`）？
- [ ] **应用-服务关系收口**：现有 `t_application_service_relation` 是否在 Phase 1 一并收敛进 `t_relationship` + `t_policy`？
