# Aegis 关系图与按位分发权限引擎设计

> 状态：Draft（核心模型、库表、接口协议与高性能引擎已定稿，分期落地中）

本文档定义 Heliantheon 新一代权限鉴权体系：以**「两点可达即权限、建边即赋权」**为第一性原理，以 **`Relation`（关系边）+ `Policy`（预制常驻 `scope` 包）** 为唯一核心抽象，**按 `service_id` 严格隔离、纯正向可达（无 `allow`/`deny`）**，结合**内存有向图（CSR 紧凑布局 + 骨架/用户边分层缓存）、`ScopeTree` 祖先掩码、`uint64` 按位分发、`edges` 动态桥接与 `List` 参数下推**，统一承载高并发运行时鉴权（`Check` / `BatchCheck` / `Scope`）以及管理端查询、权限裁剪与 `Explain` 诊断。

---

## 1. 背景与现网问题

现有鉴权实现分散在 `hermes`（`t_relationship`）、`aegis`（`POST /api/check`）与 `aegis-go`（`Manager.Check` / `guard/requirement`），存在以下结构性缺口：

1. **SDK 与服务端协议脱节**：`aegis-go` 发送单数 `relation` 并期望 `{ allowed: bool }`，而 `aegis` 的 `/api/check` 要求复数 `relations: []string` 并返回 `{ results: map[string]bool }`；且服务端忽略 `subject_type`，硬编码按 `user` 查询。
2. **单跳平表扫描，不是完整图模型**：`CheckRelations` 直接全量拉取某用户在某 `service_id` 下的记录做字符串匹配，不支持组展开、嵌套组、层级透传，也未过滤 `expires_at`。
3. **缺少关系与策略包解耦**：关系里混用了 `owner` / `editor` / `viewer` 等权限角色语义，缺少将“实体关系”与“预制 `scope` 策略包”解耦的统一机制，也受限于旧接口按 `(app_id, service_id)` 切碎的单应用视图。
4. **原语与管理诊断能力缺失**：仅有单次 `Check`，缺失 `BatchCheck`（按位并行分发）、`Scope`（参数下推过滤），以及管理端面向**权限裁剪**的 `Policy`/`Relation` 全量检索与 `Explain` 链路测试能力；`aegis-go` 的 `AnyOf`/`AllOf` 只能并发发起 $N$ 次 HTTP 请求。
5. **每次校验穿透数据库**：没有内存图快照与增量刷新机制，无法支撑十万级 QPS 高频细粒度鉴权。

---

## 2. 核心设计原则

1. **本质是两点可达，赋权即建边（纯正向模型，无 `allow` / `deny`）**：
   - 运行时鉴权只回答“起点能否沿边到达目标资源上的目标 `scope`”，**绝不返回整条计算链路**；
   - 不引入 `allow` / `deny` 规则对冲——可达即有权限，不可达即无权限；管理端通过全量检索和 `Explain` 定位全部授予路径，精准删边或收缩 `Policy` 完成**权限裁剪**。
2. **只有 `Relation` + `Policy`，不引入多余概念**：
   - **`Policy`**：服务内预制的、常驻内存的 `scope / op` 集合（`scopes[]`），预热编译为位图；
   - **`Relation`**：服务内实体之间的三类纯图论边——任意业务命名的普通聚合边（`EdgeLink`，如 `members`、`belongs_to`、`in_dept`）、策略边（`EdgePolicy`，`@<policy_id>`）与资源层级透传边（`EdgePass`，`*`）。权限图严格遵循**「建边即赋权」**，不混存无权业务展示关系（如 `followed`、`created_by`）。
3. **按 `service_id` 严格隔离，不存在 `global`**：
   - 每个服务（含 `hermes` 自身）独立拥有自己的 `t_policy`、`t_relationship`、内存 `Graph` 与 `ScopeTree`；
   - 同服务下的多个应用共享该服务的同一张图（打破“单应用孤岛”），调用方应用的能力上限由 `app → service:<service_id>` 的可达策略位图统一约束；不同服务间完全隔离，彻底避免多服务内存爆炸、全局位图膨胀与跨服务刷新抖动。
4. **零表达式 DSL，一切归约为“传递 + 可达性”**：
   - `scope` 构成段级前缀树（`ScopeTree`），查询时按 `/` 收集路径上所有祖先（含通配根 `*`）组成 `Mask`，天然向下覆盖未入库的任意子路径；
   - 引擎**无内置“用户组”概念，也不硬编码 `member` 等关系名**，一切归约为两阶段纯图论状态机：**`(EdgeLink)* → @<policy_id>（赋权跃迁）→ (EdgePass *)*`**。任意非 `@`、非 `*` 的普通边在赋权前传递主体可达；经过 `@<policy_id>` 进入持权态后，只沿 `*` 向下透传位图，不再沿普通边行走，也不再二次激活下游 `@<policy_id>`——天然杜绝管理权限串权与向上倒灌，无需 `#` 伪节点；需对同一群人细分权限时，按“角色即 `Policy`”原则直接加一层普通中间节点即可；
   - 不写死固定等级大小（如 `admin > developer`），权限覆盖面完全由位图决定。
5. **常驻图 + `edges` 临时桥接 + `Scope` 参数下推**：
   - 权限库只存稳态关系，不灌入业务库的百万级明细表；
   - `Check` / `BatchCheck` / `Scope` / `Explain` 时，业务方通过 `edges` 动态传入本次资源的临时边（支持 `EdgeLink`、`@<policy_id>` 与 `*`，可引用未落库的新资源如 `recipe:998877`），在当次内存中叠加计算；
   - `Scope`（`List`）反查内存图返回轻量下推边界，交给业务 SQL 走原生索引和游标分页。
6. **审计完全解耦（事件驱动）**：
   - 权限库表不承载操作人、原因等审计信息；Hermes 写库后统一向 Keryx 发布领域事件，下游由独立审计服务与 Aegis 各自订阅消费。

---

## 3. 符号与语义约定

所有存储、预热结构、API 与 `Explain` 输出统一使用 4 个正交符号（已去除 `#` 与 `allow`/`deny`）：

| 符号 | 语义 | 示例 |
| --- | --- | --- |
| `:` | 实体节点标识（纯实体 `type:id`，单列直存，无 `#` 伪节点） | `user:u1`、`team:dev`、`domain:platform`、`app:atlas` |
| `/` | `scope / op` 前缀路径分隔（段级边界，天然向下覆盖；`*` 表示匹配本服务任意 scope） | `domain/application/create`、`app/code/debug`、`*` |
| `@` | **严格声明引用 `t_policy` 中的预制常驻策略** | `@domain_developer`、`@app_developer`、`@domain_admin` |
| `*` | 层级全位透传关系（从上到下携带位图原样传递） | `domain:platform -*-> app:atlas` |

> 两阶段图遍历与隐式通配根约定：
> - **相位 1（主体聚合，仅走 `EdgeLink`）**：任意非 `@`、非 `*` 的普通关系边（业务自由命名，如 `members`、`belongs_to`、`in_dept`）均可传递主体可达；角色本身由 `@<policy_id>` 表达，需要对人群再细分一层时直接加一层普通节点即可。
> - **赋权跃迁（`@<policy_id>`）**：进入相位 2 并将策略位图注入目标节点；进入相位 2 后**不再**沿 `EdgeLink` 继续行走，也**不再**二次激活下游 `@<policy_id>`（例如 `user:hr -@team_admin-> team:sub -members-> team:parent -@dev-> domain:platform` 止步于 `team:sub`，既不继承 `@dev`，也不向上倒灌到 `team:parent`）。
> - **相位 2（权限透传，仅走 `EdgePass`）**：仅沿 `*` 边携带已得位图向下透传（如 `domain:platform -*-> app:atlas`），`*` 不参与相位 1 的主体聚合。
> - **隐式通配根（保证 `Check` 与 `Scope` 一致）**：相位 2 命中 **`service:<service_id>`**（全服务根）或 **`<type>:*`**（同类型通配，如 `domain:*`）时，等价于对匹配目标存在一条隐式 `*` 透传边——`Check` / `BatchCheck` / `Scope` / `Explain` 四者统一遵循此规则。
> - **建边纪律**：权限图只存授权/归属/透传边，严禁混存非授权展示关系（如 `followed`、`created_by`）。

---

## 4. 存储层设计（PostgreSQL 18 / Hermes）

维护 **2 张核心表 + 1 张短周期无行锁同步水位表**，全部按 `service_id` 严格隔离，不做人工 `type`/`id` 拆列。

### 4.1 策略表 `t_policy`（预制常驻 `scope` 包）

一条记录定义一个服务内命名策略包；`scopes` 仅存正向 `scope / op` 前缀路径（支持 `*` 匹配全量 scope），或通过 `@<policy_id>` 组合复用同服务下的其他策略。

```sql
CREATE TABLE IF NOT EXISTS t_policy (
    _id         BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id  TEXT         NOT NULL CHECK (char_length(service_id) > 0 AND service_id !~ '\s'),
    policy_id   TEXT         NOT NULL CHECK (
        char_length(policy_id) > 0
        AND btrim(policy_id) = policy_id
        AND policy_id !~ '[@/\s]'
    ),
    name        TEXT         NOT NULL CHECK (char_length(btrim(name)) > 0),
    description TEXT         DEFAULT NULL,
    scopes      TEXT[]       NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT uk_policy_service_policy UNIQUE (service_id, policy_id)
);

COMMENT ON TABLE  t_policy            IS '服务内预制常驻 Scope 策略包';
COMMENT ON COLUMN t_policy.service_id IS '所属服务 ID（严格按服务隔离）';
COMMENT ON COLUMN t_policy.policy_id  IS '服务内唯一引用键，关系边或其他策略通过 @<policy_id> 引用';
COMMENT ON COLUMN t_policy.name       IS '策略展示名（管理端可自由编辑，不影响 @<policy_id> 引用）';
COMMENT ON COLUMN t_policy.scopes     IS '包含的 scope/op 前缀路径（如 domain/application/create、app/code、*）或 @<policy_id> 引用';

-- 服务内列表游标分页（对齐 Hermes idx_*_cursor 规范）
CREATE INDEX idx_policy_service_cursor
    ON t_policy (service_id, _id);

-- 管理端反查：哪些策略包含某 scope 或引用了 @<policy_id>（删策略前防断链）
CREATE INDEX idx_policy_scopes_gin
    ON t_policy USING GIN (scopes);
```

### 4.2 关系表 `t_relationship`（服务内常驻关系边）

直接替代 Hermes 现网的五元组平表，同时支撑**骨架常驻预热**与 **`user:` 入口边高效点查**。

```sql
CREATE TABLE IF NOT EXISTS t_relationship (
    _id         BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id  TEXT         NOT NULL CHECK (char_length(service_id) > 0 AND service_id !~ '\s'),
    entity      TEXT         NOT NULL CHECK (
        entity !~ '\s'
        AND position(':' IN entity) > 1
        AND char_length(entity) > position(':' IN entity)
    ),
    relation    TEXT         NOT NULL CHECK (char_length(relation) > 0 AND relation !~ '\s'),
    target      TEXT         NOT NULL CHECK (
        target !~ '\s'
        AND position(':' IN target) > 1
        AND char_length(target) > position(':' IN target)
    ),
    expires_at  TIMESTAMPTZ  DEFAULT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_relationship_no_self_loop CHECK (entity <> target),
    -- 1. 唯一约束 + 正向覆盖索引（user:* 入口边点查 & 通用正向查询 Index-Only Scan）
    CONSTRAINT uk_relationship UNIQUE (service_id, entity, relation, target) INCLUDE (expires_at)
);

COMMENT ON TABLE  t_relationship            IS '服务内常驻关系图边（任意普通边=EdgeLink、@<policy_id>=EdgePolicy、*=EdgePass）';
COMMENT ON COLUMN t_relationship.service_id IS '所属服务 ID（严格按服务隔离）';
COMMENT ON COLUMN t_relationship.entity     IS '起点节点（type:id，如 user:u1、team:dev、domain:platform）';
COMMENT ON COLUMN t_relationship.relation   IS '边类型与业务标签（任意非@非*普通聚合边如 members/in_dept、策略边 @<policy_id>、或透传边 *）';
COMMENT ON COLUMN t_relationship.target     IS '终点节点（type:id，如 team:dev、domain:platform、app:atlas）';
COMMENT ON COLUMN t_relationship.expires_at IS '过期时间（NULL=永不过期；支持临时授权到期实时失效）';

-- 2. 中小服务全量预热 + 管理端按服务列表游标分页
CREATE INDEX idx_relationship_service_cursor
    ON t_relationship (service_id, _id);

-- 3. 骨架预热专用部分索引（跳过百万级 user:* 入口边）
CREATE INDEX idx_relationship_skeleton
    ON t_relationship (service_id, _id)
    WHERE NOT starts_with(entity, 'user:');

-- 4. 反向遍历 + 游标分页（查谁连向某中间节点或某资源）
CREATE INDEX idx_relationship_reverse
    ON t_relationship (service_id, target, relation, _id)
    INCLUDE (entity, expires_at);

-- 5. 按 relation / @policy 反查（管理端改/删策略前秒查服务内引用边）
CREATE INDEX idx_relationship_relation
    ON t_relationship (service_id, relation, _id)
    INCLUDE (entity, target, expires_at);

-- 6. TTL 部分索引（定时清理已过期边）
CREATE INDEX idx_relationship_expires_at
    ON t_relationship (expires_at)
    WHERE expires_at IS NOT NULL;
```

### 4.3 增量同步水位表 `t_authz_change`（短周期、无行锁、非审计）

用于解决 Keryx 事件偶发丢失与 `DELETE` 删边对账，同时采用纯 `INSERT` 追加模型，避免单行版本号 `UPDATE` 在高并发写边时的行锁争抢。**不承载审计字段**，定时清理过期记录（如保留 24 小时；若消费者落后超过清理窗口则自动回退到单服务重拉）。

```sql
CREATE TABLE IF NOT EXISTS t_authz_change (
    seq         BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id  TEXT         NOT NULL CHECK (char_length(service_id) > 0 AND service_id !~ '\s'),
    kind        SMALLINT     NOT NULL CHECK (kind IN (1, 2)), -- 1=policy, 2=relationship
    op          SMALLINT     NOT NULL CHECK (op IN (1, 2)),   -- 1=upsert, 2=delete
    is_skeleton BOOLEAN      NOT NULL DEFAULT TRUE,           -- FALSE=user:* 入口边（仅失效单用户缓存，不刷骨架）
    entity_key  TEXT         NOT NULL CHECK (char_length(entity_key) > 0),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE t_authz_change IS '短周期权限增量同步水位（定时清理，供 Aegis 增量追平与删边对账，不承载审计）';

-- Aegis 按 service_id 增量追平 seq > last_seq（Index-Only Scan）
CREATE INDEX idx_authz_change_service_seq
    ON t_authz_change (service_id, seq)
    INCLUDE (kind, op, is_skeleton, entity_key);

-- 后台定时清理过期流水
CREATE INDEX idx_authz_change_created_at
    ON t_authz_change (created_at);
```

### 4.4 现有周边表对齐

- **`t_group`**：仅作为业务侧可选的 `group:<group_id>` 展示名/描述元数据表（本来就带 `service_id NOT NULL`），Aegis 引擎不感知“用户组”概念；实体间的聚合关系边统一存进 `t_relationship`（边名由业务自定）；
- **`t_application_service_relation`**：同样按 `service_id` 隔离，一期先保持兼容不动，后续可平滑收口为该 `service_id` 下的 `app:<app_id> -@<cap_policy>-> service:<service_id>` 边。

### 4.5 示例数据

围绕 `hermes` 服务下「`domain:platform` 开发与管理 + 单应用开发者 + 域到应用透传」：

```sql
-- 1. 预制常驻 scope 包（无 allow/deny，无需写死 admin > developer 等级）
INSERT INTO t_policy (service_id, policy_id, name, scopes, description) VALUES
    ('hermes', 'super',            '超级管理员', ARRAY['*'],                                      '匹配服务内任意 scope'),
    ('hermes', 'domain_developer', '域开发者',   ARRAY['domain/application/create', 'app/code'],  '可创建应用并开发域下应用'),
    ('hermes', 'app_developer',    '应用开发者', ARRAY['app/code'],                               '仅开发指定应用，不可在域下新建应用'),
    ('hermes', 'domain_admin',     '域管理员',   ARRAY['domain/application/create', 'domain/delete'], '可创建应用、管理与删除域'),
    ('hermes', 'team_admin',       '团队管理员', ARRAY['team/member/write'],                      '仅管理指定团队本身');
    -- 若需让某策略严格涵盖另一策略的全部 scope，可在 scopes 中直接包含 '@domain_admin'

-- 2. 常驻关系边（普通边名自由定义、@ 声明挂了 t_policy、* 透传位图，无 #、无内置用户组概念）
INSERT INTO t_relationship (service_id, entity, relation, target) VALUES
    ('hermes', 'user:u1',         'members',           'team:dev'),
    ('hermes', 'user:lead',       'members',           'team:dev_leads'),
    ('hermes', 'team:dev_leads',  'members',           'team:dev'),        -- 多加一层普通节点细分人群，无需 #
    ('hermes', 'team:dev_leads',  '@team_admin',       'team:dev'),        -- 负责人可管理 team:dev 本身
    ('hermes', 'team:dev',        '@domain_developer', 'domain:platform'),
    ('hermes', 'user:hr',         '@team_admin',       'team:dev'),        -- HR 仅管理 team:dev，不继承 @domain_developer
    ('hermes', 'user:u3',         '@domain_admin',     'domain:platform'),
    ('hermes', 'user:u2',         '@app_developer',    'app:atlas'),
    ('hermes', 'user:root',       '@super',            'service:hermes'),  -- 服务级通配根，Check 与 Scope 行为一致
    ('hermes', 'domain:platform', '*',                 'app:atlas');       -- 稳态层级可落库；动态业务归属在 Check 时由 edges 传入
```

行为验证：
- **`user:u1`**（域开发者）：`user:u1 -members-> team:dev -@domain_developer-> domain:platform` → 可达 `domain/application/create`；沿 `domain:platform -*-> app:atlas`（常驻或 `edges` 传入）透传 → 在 `app:atlas` 同样可达 `app/code/debug`、`app/code/deploy`（任意未单独入库的 `app/code/*` 子路径）。
- **`user:lead`**（研发负责人）：通过多加一层 `team:dev_leads`，既沿 `team:dev_leads -members-> team:dev` 继承普通成员的全部 `@domain_developer` 权限，又对 `team:dev` 单独拥有 `@team_admin`。
- **`user:hr`**（团队管理员）：经过 `@team_admin` 进入相位 2 落于 `team:dev`，不再触发 `team:dev` 出向的 `@domain_developer`，也绝不沿任何普通聚合边向上倒灌。
- **`user:u2`**（单应用开发者）：仅连到 `app:atlas` → 在 `app:atlas` 可达 `app/code/*`；未连到 `domain:platform` → 无法在域下创建新应用，也不影响同域的 `app:pallas`。
- **`user:u3`**（域管理员）：在 `domain:platform` 可达 `domain/application/create` 与 `domain/delete`；但策略未授予 `app/code`，因此在 `app/code/debug` 上 **`developer` 的权限大于 `admin`**。
- **`user:root`**（超级管理员）：挂在 `service:hermes` 隐式通配根上，`Check(target="domain:platform")` 放行，`Scope(prefixes=["domain:"])` 返回 `mode = "all"`，两者严格一致。

---

## 5. 内存引擎与十万级 QPS 架构（Aegis `internal/authz`）

### 5.1 按 `service_id` 隔离的无锁 RCU `Graph` 与 CSR 紧凑布局

每个 `service_id` 独立维护一份不可变 `Graph`，通过 `atomic.Pointer[Graph]` 提供完全无锁读（绝不使用全局 `sync.RWMutex`，避免高核数下的缓存行抖动）。

为避免边内存膨胀，边结构**绝不内联策略位图**，而是通过 `PolicyIdx uint32` 索引到紧凑策略表，并以 CSR（Compressed Sparse Row）连续数组存放邻接表，单条 `graphEdge` 仅占 **24 字节**（64 位对齐）：

```go
type nodeID uint32

type Graph struct {
    ServiceID string
    Seq       uint64 // 对齐 t_authz_change.seq

    // 1. 节点字符串整数化（热路径零字符串分配与哈希）
    Nodes map[string]nodeID
    Names []string // nodeID -> entity 字符串（Explain / Scope 反查用）

    // 2. 服务内 ScopeTree（按 '/' 分段，查询时收集祖先位拼出 Mask）
    //    - t_policy.scopes 中每个不同路径分配 1 个 bit（'*' 占根 bit）
    //    - Tree.Mask(scope) 沿 '/' 汇总所有已存在祖先 bit，支持未入库的任意子路径
    Scopes *ScopeTree

    // 3. 预编译策略位图表（已展开 @ 引用并完成拓扑环检测；纯正向，无 Deny）
    Policies     []bitSet // <= 128 bit 内联 [2]uint64 零堆分配，超 128 自动溢出切片
    PolicyByName map[string]uint32
    PolicyNames  []string

    // 4. CSR 紧凑正向邻接表（每条边仅存 PolicyIdx，不内联位图）
    OutOffsets []uint32
    OutEdges   []graphEdge
    EdgeLabels []string // 与 OutEdges 等长，仅 Explain 时读取原始边名
}

type graphEdge struct {
    Peer      nodeID   // 4B
    Kind      EdgeKind // 1B: EdgeLink（相位1聚合）| EdgePolicy（@policy 跃迁）| EdgePass（相位2 * 透传）
    _         [3]byte
    PolicyIdx uint32   // 4B: Kind == EdgePolicy 时指向 Policies[PolicyIdx]
    ExpiresAt int64    // 8B: Unix 秒，0=永不过期；遍历时实时比对 now
}
```

### 5.2 统一分层常驻路径（单代码路径，防爆炸与写放大）

表不拆，引擎统一采用**「骨架 `Graph` 无锁常驻 + `user:` 入口边分片缓存」**单一代码路径：

1. **常驻骨架层（`atomic.Pointer[Graph]`）**：
   - 通过 `idx_relationship_skeleton` 加载 `t_policy` + 非 `user:` 起点边（中间聚合节点间的边、聚合节点 → 资源、资源 → 资源）；
   - 体量只跟稳态组织/核心资源数走（几 MB），永远不会随用户数增长爆炸。
2. **用户入口边缓存层（分片缓存 + `singleflight`）**：
   - `user:*` 起点边按 `(service_id, user_id)` 存入 64 分片有界缓存，未命中时经 `singleflight` 合并回源走 `uk_relationship` 单次 Index-Only Scan（超大服务可叠 Redis 二级缓存）；
   - **中小体量服务**（如总 `user:` 边数低于阈值）可在首次加载时将 `user:` 边一并预热进分片缓存，运行时 **100% 命中、0 回源**；
   - **消除写放大**：用户归属变更或个人临时授权写入时 `t_authz_change.is_skeleton = FALSE`，仅 O(1) 失效该 `user_id` 的缓存 key，**完全不触发骨架 `Graph` 重建**。

### 5.3 祖先掩码 `Mask` 与纯正向两阶段按位传递

1. **查询期祖先掩码 `ScopeTree.Mask(scope)`（解决未入库子路径）**：
   - `t_policy` 编译期不对策略做子树展开，每条策略原样保留自身（及 `@` 引用）出现过的 `scope` bit；
   - 查询 `app/code/deploy` 时，沿 `/` 从根向下收集路径上所有已存在祖先节点（`*` → `app` → `app/code` → `app/code/deploy`）的 bit 按位或得到 `mask`；
   - 判定策略是否满足目标 `scope` 只需一次按位与：`Policies[pIdx].Intersects(mask)`——即使 `app/code/deploy` 从未单独出现在 `t_policy` 中，也能 O(段数) 精确命中 `app/code` 或 `*`。
2. **两阶段按位传递与查询投影（与全局权限数脱钩）**：
   - **相位 1（`walkLinks`，仅走 `EdgeLink`）**：从 `actor` 出发沿任意普通关系边做主体可达闭包，收集所有可达节点发出的 `EdgePolicy` 边（`*` 不参与相位 1；经过任意 `user:*` 节点时自动从分片缓存读取其出边）；
   - **赋权跃迁（经 `EdgePolicy` 进入相位 2）**：
     - `Check` 只需 1 bit（`Policies[pIdx].Intersects(mask)`），命中目标（精确 `target`、`<type>:*` 或 `service:<service_id>`）直接短路返回 `true`；
     - `BatchCheck` 按 64 条切块，将命中的项投影成单个 **`uint64`（8 字节）** 沿相位 2 下传，命中即清零 `pendingBits`，`pendingBits == 0` 立刻终止；
   - **相位 2（仅走 `EdgePass` `*`）**：携带位图沿常驻 `*` 边与请求 `edges` 临时边向下透传，绝不再走 `EdgeLink` 或二次激活下游 `EdgePolicy`；
   - **天然断环与深度上限**：相位 2 按 `newMask := incoming &^ seen[node]` 去重，全流程限制总跳数 `maxDepth`（默认 `16`）；
   - **调用方应用能力上限（`allowApp`）**：若请求携带 `app`，额外校验 `app` 是否能经相位 1 到达 `service:<service_id>` 并满足目标 `mask`。

### 5.4 面向十万级 QPS 的传输与演进路径

- **高频主通道使用 gRPC**：服务间高频鉴权走 **gRPC（HTTP/2 多路复用 + Protobuf）+ 连接/短周期 CT 验签缓存**，避免 HTTP/1.1 + JSON 编解码与重复非对称验签成为瓶颈（单 8 核节点可承载 8–15 万 QPS，并支持无状态水平扩容）；HTTP JSON 接口保留用于低频接入与管理端。
- **热点服务平滑下沉（`service_id` 隔离红利）**：因为每个服务的 `Graph` 独立且体量极小，未来对单服务十万级以上 QPS 的超热点业务，`aegis-go` SDK / Sidecar 可直接订阅该服务自身的快照与变更流，将网络 RPC 降为进程内亚微秒调用。

---

## 6. 接口划分：运行时鉴权、管理端 CRUD 与 `Explain`

严格切分**运行时数据面（Aegis）**与**控制面管理（Hermes）**，并把**管理端诊断 `Explain`** 放在 Aegis 上复用同一份线上内存 `Graph`。

```text
                [Aegis 内存图引擎 (Graph + userCache)]         [业务侧]
Check / Batch:  user:u1 ─▶ team:dev ─▶ domain:platform   ═══▶  app:atlas（由请求 edges 临时桥接）
Scope (List):   user:u1 ─▶ team:dev ─▶ [domain:platform] ──▶   下推参数给业务 SQL：WHERE domain_id IN (...)
Explain (管理): user:u1 ─▶ team:dev ─▶ domain:platform   ──▶   返回完整命中路径，指导管理端权限裁剪
```

### 6.1 运行时鉴权原语（Aegis，只判可达/下推，不返回链路）

所有运行时原语均由调用方服务 CT（ClientToken）确定 `service_id`，业务服务不可跨服务查询；同时提供 gRPC（高频首选）与 HTTP 入口。

#### `Check` — 单点可达性判定

`AuthzService/Check` / `POST /api/authz/check`

```json
{
  "actor": "user:u1",
  "app": "app:atlas",
  "scope": "app/code/debug",
  "target": "app:atlas",
  "edges": [
    { "entity": "domain:platform", "relation": "*", "target": "app:atlas" }
  ]
}
```

- `edges`（可选）：业务提供的临时桥接边数组，与 `t_relationship` 同构（支持普通边、`@<policy_id>`、`*`，可引用快照中尚不存在的业务资源如 `recipe:998877`），仅在本次请求内存中作为只读 overlay 叠加（不写库、不影响其他请求）。
- 返回：`{ "allowed": true }`；只返回布尔结果，绝不返回链路。任何网络/超时/内部错误在 SDK 层一律 fail-closed（403）。

#### `BatchCheck` — 按位并行分发

`AuthzService/BatchCheck` / `POST /api/authz/batch-check`

```json
{
  "actor": "user:u1",
  "app": "app:atlas",
  "edges": [
    { "entity": "domain:platform", "relation": "*", "target": "app:atlas" }
  ],
  "items": [
    { "scope": "domain/application/create", "target": "domain:platform" },
    { "scope": "domain/delete",             "target": "domain:platform" },
    { "scope": "app/code/debug",            "target": "app:atlas" },
    { "scope": "app/code/deploy",           "target": "app:atlas" }
  ]
}
```

返回：

```json
{
  "results": {
    "domain:platform": {
      "domain/application/create": true,
      "domain/delete": false
    },
    "app:atlas": {
      "app/code/debug": true,
      "app/code/deploy": true
    }
  }
}
```

按 `target -> scope -> bool` 映射返回，避免调用方依赖数组下标对齐（且与前后端按对象/操作查询的语义一致）。

执行优化：
1. 同 `(actor, app, edges)` 只跑一次相位 1（只查一次 `user:` 入口边）；
2. 按 64 条切块（`uint64` query mask），同块内缓存 `policyIdx -> uint64` 投影，命中即短路 `allowedBits |= hit; pendingBits &^= hit`，`pendingBits == 0` 提前终止；
3. **`aegis-go` 联动**：`guard/requirement` 的 `AnyOf` / `AllOf` / `Not` 先判定本地零成本条件（`User` / `Factor`），将剩余所有权限条件合并为 **1 次 `BatchCheck`**，拿回位结果后本地求布尔树。

#### `Scope`（`List`）— 纯下推参数

`AuthzService/Scope` / `POST /api/authz/scope`

```json
{
  "actor": "user:u1",
  "app": "app:atlas",
  "scope": "domain/application/read",
  "types": ["domain", "app"],
  "edges": []
}
```

返回：

```json
{
  "mode": "scoped",
  "targets": {
    "domain": ["platform", "consumer"],
    "app": ["atlas"]
  }
}
```

- `types` 传入纯资源类型名（如 `["domain", "app"]`，不带尾冒号），响应 `targets` 的 key 同样为纯资源类型名；
- `mode = "none"`：主体无任何可达路径，业务层**直接返回空列表，不查询数据库**；
- `mode = "all"`：主体命中 `service:<service_id>` 或任一 `<type>:*`（如 `domain:*`），业务层零附加权限 `WHERE`；
- `mode = "scoped"`：`aegis-go` 提供轻量 Binder，将资源类型按 `OR` 语义映射到业务表字段（如 `WHERE domain_id IN (...) OR app_id IN (...)`），无缝兼容 `common/filter` 和 `pagination.CursorPaginate`。

### 6.2 前端直连自查接口（Aegis，UAT 认证，仅用于 UI 显隐）

前端（如 Atlas / Pallas）持有用户自己的 `UAT`（`Authorization: Bearer <UAT>`），可直接调用 Aegis 的 `/api/authz/self/*` 端点完成按钮、菜单与页面元素的权限判定（跨域 CORS + `Cache-Control: no-store`）。

**强安全边界**：
- `service_id = uat.Audience()`、`actor = "user:" + uat.OpenID()`、`app = "app:" + uat.ClientID()` **全部从服务端验签后的 UAT 强制推导**；
- 请求体**严禁接受 `actor`、`app`、`edges`**（防止客户端越权查他人权限或伪造临时桥接边）；
- 不对浏览器暴露 `/api/authz/scope`（防全图枚举）与 `/api/authz/explain`（防权限拓扑泄露）；
- 前端自查结果**仅用于 UI 渲染显隐**，所有写操作与敏感读操作仍由后端业务服务使用 CT 调 `/api/authz/check` 做最终强兜底。

三个前端端点：
- `POST /api/authz/self/scopes`（**首推**：进页面一次拉回当前用户在指定目标上已去冗余、已按 `app` 能力裁剪的有效 `scope` 列表，前端本地按 `/` 前缀匹配）：
  - 请求：`{ "targets": ["domain:platform", "app:atlas"] }`
  - 响应：`{ "scopes": { "domain:platform": ["domain/application/create"], "app:atlas": ["app/code"] } }`
- `POST /api/authz/self/batch-check`（针对明确操作清单批量自查）：
  - 请求：`{ "items": [{ "scope": "app/code/deploy", "target": "app:atlas" }] }`
  - 响应：`{ "results": { "app:atlas": { "app/code/deploy": true } } }`
- `POST /api/authz/self/check`（单点兜底自查）：
  - 请求：`{ "scope": "app/code/deploy", "target": "app:atlas" }`
  - 响应：`{ "allowed": true }`

> 全部 `/api/authz/*` 接口发生 4xx/5xx 时统一返回 Aegis 标准错误体 `{ "error": "...", "error_description": "..." }`（引擎未就绪返回 503，内部错误统一脱敏并记录可观测性 Span）。

### 6.3 管理端接口与 `Explain`（查询、配置与权限裁剪）

#### Hermes 控制面：`Policy` 与 `Relation` 管理接口

按 `service_id` 隔离，提供给 Atlas 管理端与自动化工具使用：
- **`Policy` 管理**：
  - CRUD + 服务内列表游标分页；
  - 写入强校验：检验 `@<policy_id>` 引用的存在性并执行拓扑环检测；
  - 删除保护与影响面反查：利用 `idx_policy_scopes_gin` 与 `idx_relationship_relation`，秒查引用了该策略的其他策略和关系边，防止误删断链。
- **`Relation` 管理**：
  - 边的增删改（含 `expires_at` 设置与续期）；
  - 双向与按关系检索：正向查 `entity` 连出去的边（`uk_relationship`）、反向查连向 `target` 的所有主体（`idx_relationship_reverse` + 游标分页）、按 `relation` / `@policy_id` 反查授权面（`idx_relationship_relation`）。

#### Aegis 诊断面：`Explain`（类比 `EXPLAIN SQL`，专供管理端测试与权限裁剪）

`POST /api/authz/explain`（仅限高权管理调用，绝不对普通业务鉴权或浏览器 UAT 暴露）

- **输入**：`service_id`（可选，跨服务仅限 `hermes` 控制面）、`actor`、`scope`、`target`（可选 `app`、`edges`）；
- **执行**：直接运行在 Aegis **线上同一份 `Graph` + `userCache`** 上，走不剪枝、带路径记录的诊断遍历，确保 `Explain` 看到的计算过程与线上 `Check` **100% 同源**；
- **返回**：
  - 最终判定结果（`allowed`、当前快照 `seq`、`app_allowed`）；
  - **全部命中计算链路 `paths`**（逐跳列出 `entity` / `relation` / `target` / `kind`（`"link"` / `"policy"` / `"pass"`） / `overlay`，与 `t_relationship` / `edges` 字段一致；同时给出命中的 `policy_id`、`matched_scope` 及是否命中隐式 `wildcard_root`）——便于管理员在**权限裁剪**时一眼识别是否存在多条独立可达路径，避免只删一条边仍残留权限；
  - 若不可达，给出断路提示 `reason` 与跳过的过期边数 `expired_edges`（例如被 `app` 能力上限拦截、无策略覆盖目标 `scope`、或仅存在已过期边）。

---

## 7. 安全边界、同步与事件解耦

- **建边即赋权与能力边界**：`t_relationship` 中所有非 `@`、非 `*` 的普通关系边均在相位 1 传递主体可达，因此权限图严禁混存非授权展示关系（如 `followed`、`created_by`）。此外，纯正向图模型主动舍弃单点 `deny` 挖洞、同类型嵌套资源的部分位图透传（未来若需可扩展透传掩码）以及动态 ABAC 条件表达式（归业务代码层判定）。
- **服务隔离与防越权**：运行时鉴权接口从调用方 CT 强制提取 `service_id`，业务服务无法查询或污染其他服务的权限图；`Explain` 仅对受控管理面开放。
- **Fail-Closed**：快照未就绪、网络异常、超时或内部错误时一律拒绝放行。
- **TTL 实时生效**：预热查询过滤已过期边；内存遍历时再次校验 `edge.ExpiresAt > now`，确保临时授权到点立即失效，不受缓存或清理任务延迟影响。
- **循环引用防护**：Hermes 写 `t_policy` 时与 Aegis 预热编译期双重执行拓扑排序检测 `@` 环；编译期检测到异常环拒绝切换新快照并告警，保留上一版可用快照。
- **变更事件与审计解耦**：Hermes 修改 `t_policy` / `t_relationship` 时，同事务向 `t_authz_change` 追加同步水位记录，提交后按 `eventing-harness` 规范经 Keryx 发布领域事件（如 `com.heliantheons.authz.changed`）：
  - **Aegis** 订阅事件执行单服务增量刷新或单用户缓存失效，并定时通过 `t_authz_change` 兜底追平漏消息与删边；
  - **独立审计服务** 订阅同一事件流统一落盘审计日志，权限库本身不承载任何审计表或审计字段。

---

## 8. 演进与分期落地计划

1. **Phase 1 — Hermes 存储、管理接口与事件基座**
   - 迁移/落地 `t_policy`、`t_relationship` 与 `t_authz_change` 表结构及覆盖/部分索引；
   - 以向后兼容方式在 `proto/v1` 新增 `AuthzService`（预热骨架 / 全量 / 增量水位 / 单用户入口边点查），通过 `buf breaking` 检查并发布新 `schema/*` tag；
   - 提供按 `service_id` 隔离的 `Policy` + `Relation` 管理 CRUD 与双向检索 API；
   - 预留 `AuthzEventPublisher` 接口并按 `eventing-harness` 接入 Keryx 发布变更事件（供 Aegis 与独立审计服务订阅）。
2. **Phase 2 — Aegis 内存权限引擎与 `Explain`**
   - 新增 `internal/authz`（按 `service_id` 隔离的 `Graph`、`ScopeTree`、CSR 邻接表、分片无锁 `user:` 缓存 + `singleflight`、增量追平与 `Check` / `BatchCheck` / `Scope` / `Explain`）；
   - 上线 HTTP `/api/authz/{check,batch-check,scope,explain}` 与 gRPC `AuthzService/{Check,BatchCheck,Scope}`，对齐并逐步下线旧 `/api/check`。
3. **Phase 3 — `aegis-go` SDK 升级**
   - 修复当前断裂的 `Manager.Check` 协议，切入 gRPC 主通道，补齐 `BatchCheck`、`Scope` 与 `edges` 支持；
   - 升级 `guard/requirement` 组合器将多条权限条件折叠为单次 `BatchCheck`；
   - 提供 `Scope` → `common/filter` / GORM 下推 Binder。
4. **Phase 4 — 业务服务接入与 Atlas 权限裁剪台**
   - `hermes`、`chaos`、`ambrosia` 列表接口接入 `Scope` 下推与 `edges` 细粒度 `Check`；
   - Atlas 管理面落地按服务组织的 `Policy` / `Relation` 管理页与 `Explain` 权限裁剪排错台；
   - 文档定稿合入后同步补充 `design-docs/README.md` 索引。

---

## 9. 待细化的开放问题（Open Questions）

- [ ] **应用-服务关系收口时机**：一期保持 `t_application_service_relation` 兼容不动；待新引擎上线后统一迁移为 `app:<id> -@<cap>-> service:<service_id>`。
- [ ] **`Explain` 裁剪模拟（`what-if`）**：一期先做当前快照的真实链路追踪，二期评估是否支持请求级临时删边/改边预演裁剪效果。
- [ ] **超大服务预热阈值与 Redis 二级缓存**：单服务启动全量预热 `user:` 入口边的默认阈值（如 50 万边）及可选 Redis 二级缓存开关配置格式。
- [ ] **SDK 本地快照下沉**：针对单服务十万级以上 QPS 的超热点服务，后续评估通过 `aegis-go` Sidecar / 进程内订阅该服务 `Graph` 实现零网络开销。
