package authz

import (
	"context"
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

// Option 配置 Engine 的可选参数。
type Option func(*Engine)

// WithMaxDepth 设置图遍历最大跳数（默认 16）。
func WithMaxDepth(d int) Option {
	return func(e *Engine) {
		if d > 0 {
			e.maxDepth = d
		}
	}
}

// WithUserCacheSize 设置每个服务的分片用户缓存容量上限（默认 65536）。
func WithUserCacheSize(size int) Option {
	return func(e *Engine) {
		if size > 0 {
			e.userCacheSize = size
		}
	}
}

// WithNowFunc 注入时钟函数（便于测试 TTL 到期行为）。
func WithNowFunc(fn func() time.Time) Option {
	return func(e *Engine) {
		if fn != nil {
			e.now = fn
		}
	}
}

type serviceState struct {
	graph atomic.Pointer[Graph]
	users *userCache
	sf    singleflight.Group
}

type policyHit struct {
	policyIdx uint32
	target    nodeID
	depth     int
}

type queueNode struct {
	node  nodeID
	depth int
}

type batchNode struct {
	node  nodeID
	mask  uint64
	depth int
}

// epochSet 基于版本号数组的复用去重表，避免热路径分配 map[nodeID]struct{}。
type epochSet struct {
	gen  uint32
	seen []uint32
}

func (s *epochSet) reset(size int) {
	if size > len(s.seen) {
		s.seen = make([]uint32, size)
		s.gen = 1
		return
	}
	s.gen++
	if s.gen == 0 {
		clear(s.seen)
		s.gen = 1
	}
}

func (s *epochSet) mark(id nodeID) bool {
	if int(id) >= len(s.seen) {
		grown := make([]uint32, max(int(id)+1, len(s.seen)*2))
		copy(grown, s.seen)
		s.seen = grown
	}
	if s.seen[id] == s.gen {
		return false
	}
	s.seen[id] = s.gen
	return true
}

// maskTable 基于版本号数组的 uint64 复用位表，供 BatchCheck 相位 2 零 map 分配传播。
type maskTable struct {
	gen   uint32
	gens  []uint32
	masks []uint64
}

func (m *maskTable) reset(size int) {
	if size > len(m.gens) {
		m.gens = make([]uint32, size)
		m.masks = make([]uint64, size)
		m.gen = 1
		return
	}
	m.gen++
	if m.gen == 0 {
		clear(m.gens)
		m.gen = 1
	}
}

func (m *maskTable) merge(id nodeID, incoming uint64) uint64 {
	if int(id) >= len(m.gens) {
		n := max(int(id)+1, len(m.gens)*2)
		g := make([]uint32, n)
		v := make([]uint64, n)
		copy(g, m.gens)
		copy(v, m.masks)
		m.gens = g
		m.masks = v
	}
	if m.gens[id] != m.gen {
		m.gens[id] = m.gen
		m.masks[id] = incoming
		return incoming
	}
	added := incoming &^ m.masks[id]
	m.masks[id] |= added
	return added
}

// Engine 管理按 service_id 隔离的无锁权限图与分片用户缓存，提供 Check / BatchCheck / Scope / Explain。
type Engine struct {
	loader        Loader
	services      sync.Map // serviceID -> *serviceState
	maxDepth      int
	userCacheSize int
	now           func() time.Time
	epochPool     sync.Pool
	maskPool      sync.Pool
}

// NewEngine 创建权限引擎实例。
func NewEngine(loader Loader, opts ...Option) *Engine {
	e := &Engine{
		loader:        loader,
		maxDepth:      defaultMaxDepth,
		userCacheSize: defaultUserCacheSize,
		now:           time.Now,
	}
	e.epochPool.New = func() any { return &epochSet{} }
	e.maskPool.New = func() any { return &maskTable{} }
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// Reload 全量重建指定服务的骨架 Graph（若 Loader 返回 UserEdges 则同步预热分片缓存）。
// 编译失败时保留旧快照不切换（fail-safe）。
func (e *Engine) Reload(ctx context.Context, serviceID string) error {
	st := e.stateFor(serviceID)
	_, err, _ := st.sf.Do("reload", func() (any, error) {
		data, loadErr := e.loader.LoadService(ctx, serviceID)
		if loadErr != nil {
			return nil, fmt.Errorf("加载服务权限数据失败: %w", loadErr)
		}
		g, buildErr := BuildGraph(serviceID, data.Seq, data.Policies, data.SkeletonEdges)
		if buildErr != nil {
			return nil, fmt.Errorf("编译服务权限图失败: %w", buildErr)
		}
		if data.UserEdges != nil {
			st.users.clear()
			st.users.prewarm(data.UserEdges)
		}
		st.graph.Store(g)
		return g, nil
	})
	return err
}

// Sync 拉取指定服务的增量变更水位并追平（骨架变更重建 Graph，user:* 边仅失效单用户缓存）。
func (e *Engine) Sync(ctx context.Context, serviceID string) error {
	st := e.stateFor(serviceID)
	cur := st.graph.Load()
	if cur == nil {
		return e.Reload(ctx, serviceID)
	}

	changes, needReload, err := e.loader.ListChanges(ctx, serviceID, cur.Seq)
	if err != nil {
		return fmt.Errorf("拉取权限增量水位失败: %w", err)
	}
	if needReload {
		return e.Reload(ctx, serviceID)
	}
	return e.ApplyChanges(ctx, serviceID, changes)
}

// ApplyChanges 应用来自 Keryx 事件或增量流水的变更。
// user:* 入口边变更仅 O(1) 失效单用户缓存，绝不触发骨架 Graph 重建。
func (e *Engine) ApplyChanges(ctx context.Context, serviceID string, changes []Change) error {
	if len(changes) == 0 {
		return nil
	}
	st := e.stateFor(serviceID)
	cur := st.graph.Load()
	if cur == nil {
		return e.Reload(ctx, serviceID)
	}

	needSkeletonReload := false
	for _, ch := range changes {
		if ch.Seq != 0 && ch.Seq <= cur.Seq {
			continue
		}
		if ch.IsSkeleton || ch.Kind == ChangePolicy {
			needSkeletonReload = true
			continue
		}
		if ch.EntityKey != "" {
			st.users.evict(ch.EntityKey)
		}
	}
	if needSkeletonReload {
		return e.Reload(ctx, serviceID)
	}
	return nil
}

// Check 执行单点两阶段可达性判定（纯布尔返回，绝不返回链路）。
func (e *Engine) Check(ctx context.Context, serviceID string, req CheckReq) (bool, error) {
	if err := validateCheckReq(serviceID, req); err != nil {
		return false, err
	}
	st, snap, err := e.getGraph(ctx, serviceID)
	if err != nil {
		return false, err
	}
	now := e.now().Unix()

	mask := snap.Scopes.Mask(req.Scope)
	if mask.isZero() {
		return false, nil
	}
	if ok, err := e.allowApp(ctx, st, snap, req.App, mask, now); err != nil || !ok {
		return false, err
	}

	var ov overlay
	ov.init(snap, req.Edges)
	var grantBuf [8]policyHit
	grants, err := e.walkLinks(ctx, st, snap, &ov, req.Actor, now, grantBuf[:0])
	if err != nil {
		return false, err
	}
	if len(grants) == 0 {
		return false, nil
	}

	targets := ov.matchTargets(req.Target, snap.ServiceRoot)
	if targets.n == 0 {
		return false, nil
	}
	return e.checkPhase2(snap, &ov, grants, mask, targets, now), nil
}

// BatchCheck 执行 64 位分块并行分发判定：相位 1 只跑一次，相位 2 仅携带 uint64 短路传播。
// 返回按 target -> scope -> bool 组织的映射，避免调用方依赖下标对齐。
func (e *Engine) BatchCheck(ctx context.Context, serviceID string, req BatchReq) (*BatchResp, error) {
	if err := validateBatchReq(serviceID, req); err != nil {
		return nil, err
	}
	resp := &BatchResp{Results: make(map[string]map[string]bool, len(req.Items))}
	for _, item := range req.Items {
		if resp.Results[item.Target] == nil {
			resp.Results[item.Target] = make(map[string]bool)
		}
		resp.Results[item.Target][item.Scope] = false
	}
	if len(req.Items) == 0 {
		return resp, nil
	}

	st, snap, err := e.getGraph(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	now := e.now().Unix()

	var appGrants []policyHit
	if req.App != "" {
		appGrants, err = e.collectAppGrants(ctx, st, snap, req.App, now)
		if err != nil {
			return nil, err
		}
		if len(appGrants) == 0 {
			return resp, nil
		}
	}

	var ov overlay
	ov.init(snap, req.Edges)
	var grantBuf [8]policyHit
	grants, err := e.walkLinks(ctx, st, snap, &ov, req.Actor, now, grantBuf[:0])
	if err != nil {
		return nil, err
	}
	if len(grants) == 0 {
		return resp, nil
	}

	serviceRoot := snap.ServiceRoot
	for base := 0; base < len(req.Items); base += 64 {
		end := min(base+64, len(req.Items))
		chunk := req.Items[base:end]
		allowedBits := e.evalBatchChunk(snap, &ov, grants, appGrants, req.App != "", serviceRoot, chunk, now)
		for i, item := range chunk {
			if (allowedBits & (uint64(1) << i)) != 0 {
				resp.Results[item.Target][item.Scope] = true
			}
		}
	}
	return resp, nil
}

// Scope 执行 List 下推边界查询，返回 none / all / scoped（Targets 按纯资源类型名分组，无尾冒号）。
func (e *Engine) Scope(ctx context.Context, serviceID string, req ScopeReq) (*ScopeResp, error) {
	if err := validateScopeReq(serviceID, req); err != nil {
		return nil, err
	}
	st, snap, err := e.getGraph(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	now := e.now().Unix()

	mask := snap.Scopes.Mask(req.Scope)
	if mask.isZero() {
		return &ScopeResp{Mode: ModeNone}, nil
	}
	if ok, err := e.allowApp(ctx, st, snap, req.App, mask, now); err != nil || !ok {
		return &ScopeResp{Mode: ModeNone}, err
	}

	var ov overlay
	ov.init(snap, req.Edges)
	var grantBuf [8]policyHit
	grants, err := e.walkLinks(ctx, st, snap, &ov, req.Actor, now, grantBuf[:0])
	if err != nil {
		return nil, err
	}
	if len(grants) == 0 {
		return &ScopeResp{Mode: ModeNone}, nil
	}
	return e.collectScope(snap, &ov, grants, mask, snap.ServiceRoot, req.Types, now), nil
}

// Scopes 查询主体在每个指定 target 上拥有的有效 scope 列表（已去冗余并按 app 能力上限裁剪）。
// 适用于前端进页面时一次拉回菜单与按钮权限，在本地按 '/' 前缀匹配。
func (e *Engine) Scopes(ctx context.Context, serviceID string, req ScopesReq) (*ScopesResp, error) {
	if err := validateScopesReq(serviceID, req); err != nil {
		return nil, err
	}
	resp := &ScopesResp{Scopes: make(map[string][]string, len(req.Targets))}
	for _, t := range req.Targets {
		resp.Scopes[t] = []string{}
	}
	if len(req.Targets) == 0 {
		return resp, nil
	}

	st, snap, err := e.getGraph(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	now := e.now().Unix()

	var appScopes []string
	if req.App != "" {
		appGrants, err := e.collectAppGrants(ctx, st, snap, req.App, now)
		if err != nil {
			return nil, err
		}
		appScopes = collectRawScopes(snap, appGrants)
		if len(appScopes) == 0 {
			return resp, nil
		}
	}

	var ov overlay
	ov.init(snap, req.Edges)
	var grantBuf [8]policyHit
	grants, err := e.walkLinks(ctx, st, snap, &ov, req.Actor, now, grantBuf[:0])
	if err != nil {
		return nil, err
	}
	if len(grants) == 0 {
		return resp, nil
	}

	e.collectTargetScopes(snap, &ov, grants, appScopes, req.App != "", req.Targets, now, resp.Scopes)
	return resp, nil
}

func (e *Engine) stateFor(serviceID string) *serviceState {
	if v, ok := e.services.Load(serviceID); ok {
		st, _ := v.(*serviceState) //nolint:errcheck // map only stores *serviceState
		return st
	}
	fresh := &serviceState{users: newUserCache(e.userCacheSize)}
	actual, _ := e.services.LoadOrStore(serviceID, fresh)
	st, _ := actual.(*serviceState) //nolint:errcheck // map only stores *serviceState
	return st
}

func (e *Engine) getGraph(ctx context.Context, serviceID string) (*serviceState, *Graph, error) {
	st := e.stateFor(serviceID)
	if g := st.graph.Load(); g != nil {
		return st, g, nil
	}
	if err := e.Reload(ctx, serviceID); err != nil {
		return nil, nil, err
	}
	g := st.graph.Load()
	if g == nil {
		return nil, nil, ErrNotReady
	}
	return st, g, nil
}

// walkLinks 执行相位 1：(EdgeLink)*，收集可达节点发出的全部 @policy 跃迁。
func (e *Engine) walkLinks(
	ctx context.Context,
	st *serviceState,
	snap *Graph,
	ov *overlay,
	actor string,
	now int64,
	grants []policyHit,
) ([]policyHit, error) {
	startID, ok := ov.lookup(actor)
	if !ok {
		if !isUserEntity(actor) {
			return nil, nil
		}
		startID = ov.intern(actor)
	}

	visited := e.borrowEpochSet(ov.nodeCount())
	defer e.returnEpochSet(visited)

	visited.mark(startID)
	var qBuf [16]queueNode
	qBuf[0] = queueNode{node: startID, depth: 0}
	queue := qBuf[:1]

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.depth >= e.maxDepth {
			continue
		}
		nextDepth := cur.depth + 1
		grants, queue = expandSkeletonPhase1(snap, cur.node, nextDepth, now, visited, grants, queue)

		if name := ov.name(cur.node); isUserEntity(name) {
			uEdges, err := st.users.getOrLoad(ctx, snap.ServiceID, name, e.loader)
			if err != nil {
				return nil, err
			}
			grants, queue = expandUserPhase1(snap, ov, uEdges, nextDepth, now, visited, grants, queue)
		}

		grants, queue = expandOverlayPhase1(ov, cur.node, nextDepth, now, visited, grants, queue)
	}
	return grants, nil
}

func expandSkeletonPhase1(
	snap *Graph,
	cur nodeID,
	nextDepth int,
	now int64,
	visited *epochSet,
	grants []policyHit,
	queue []queueNode,
) ([]policyHit, []queueNode) {
	if int(cur) >= len(snap.Names) {
		return grants, queue
	}
	for _, edge := range snap.outSlice(cur) {
		if edge.ExpiresAt != 0 && now >= edge.ExpiresAt {
			continue
		}
		grants, queue = appendPhase1Edge(edge.Kind, edge.Peer, edge.PolicyIdx, nextDepth, visited, grants, queue)
	}
	return grants, queue
}

func expandUserPhase1(
	snap *Graph,
	ov *overlay,
	uEdges []cachedEdge,
	nextDepth int,
	now int64,
	visited *epochSet,
	grants []policyHit,
	queue []queueNode,
) ([]policyHit, []queueNode) {
	for _, ue := range uEdges {
		if ue.ExpiresAt != 0 && now >= ue.ExpiresAt {
			continue
		}
		switch ue.Kind {
		case EdgeLink:
			peer := ov.intern(ue.Target)
			if visited.mark(peer) {
				queue = append(queue, queueNode{node: peer, depth: nextDepth})
			}
		case EdgePolicy:
			pIdx, ok := snap.PolicyByName[ue.PolicyName]
			if !ok {
				continue
			}
			peer := ov.intern(ue.Target)
			grants = append(grants, policyHit{policyIdx: pIdx, target: peer, depth: nextDepth})
		case EdgePass:
			// 相位 1 严格忽略 '*'
		}
	}
	return grants, queue
}

func expandOverlayPhase1(
	ov *overlay,
	cur nodeID,
	nextDepth int,
	now int64,
	visited *epochSet,
	grants []policyHit,
	queue []queueNode,
) ([]policyHit, []queueNode) {
	for _, oe := range ov.extraOut(cur) {
		if oe.expiresAt != 0 && now >= oe.expiresAt {
			continue
		}
		grants, queue = appendPhase1Edge(oe.kind, oe.peer, oe.policyIdx, nextDepth, visited, grants, queue)
	}
	return grants, queue
}

func appendPhase1Edge(
	kind EdgeKind,
	peer nodeID,
	policyIdx uint32,
	nextDepth int,
	visited *epochSet,
	grants []policyHit,
	queue []queueNode,
) ([]policyHit, []queueNode) {
	switch kind {
	case EdgeLink:
		if visited.mark(peer) {
			queue = append(queue, queueNode{node: peer, depth: nextDepth})
		}
	case EdgePolicy:
		grants = append(grants, policyHit{
			policyIdx: policyIdx,
			target:    peer,
			depth:     nextDepth,
		})
	case EdgePass:
		// 相位 1 严格忽略 '*'
	}
	return grants, queue
}

func (e *Engine) checkPhase2(
	snap *Graph,
	ov *overlay,
	grants []policyHit,
	mask bitSet,
	targets targetSet,
	now int64,
) bool {
	visited := e.borrowEpochSet(ov.nodeCount())
	defer e.returnEpochSet(visited)

	var qBuf [16]queueNode
	queue := qBuf[:0]
	for _, g := range grants {
		if !snap.Policies[g.policyIdx].intersects(mask) {
			continue
		}
		if targets.has(g.target) {
			return true
		}
		if g.depth < e.maxDepth && visited.mark(g.target) {
			queue = append(queue, queueNode{node: g.target, depth: g.depth})
		}
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.depth >= e.maxDepth {
			continue
		}
		hit, nextQ := stepCheckPass(snap, ov, cur, now, targets, visited, queue)
		if hit {
			return true
		}
		queue = nextQ
	}
	return false
}

func stepCheckPass(
	snap *Graph,
	ov *overlay,
	cur queueNode,
	now int64,
	targets targetSet,
	visited *epochSet,
	queue []queueNode,
) (bool, []queueNode) {
	nextDepth := cur.depth + 1
	hit, queue := stepSkeletonCheckPass(snap, cur.node, nextDepth, now, targets, visited, queue)
	if hit {
		return true, queue
	}
	return stepOverlayCheckPass(ov, cur.node, nextDepth, now, targets, visited, queue)
}

func stepSkeletonCheckPass(
	snap *Graph,
	cur nodeID,
	nextDepth int,
	now int64,
	targets targetSet,
	visited *epochSet,
	queue []queueNode,
) (bool, []queueNode) {
	if int(cur) >= len(snap.Names) {
		return false, queue
	}
	for _, edge := range snap.outSlice(cur) {
		if !isActivePass(edge.Kind, edge.ExpiresAt, now) {
			continue
		}
		if targets.has(edge.Peer) {
			return true, queue
		}
		if visited.mark(edge.Peer) {
			queue = append(queue, queueNode{node: edge.Peer, depth: nextDepth})
		}
	}
	return false, queue
}

func stepOverlayCheckPass(
	ov *overlay,
	cur nodeID,
	nextDepth int,
	now int64,
	targets targetSet,
	visited *epochSet,
	queue []queueNode,
) (bool, []queueNode) {
	for _, oe := range ov.extraOut(cur) {
		if !isActivePass(oe.kind, oe.expiresAt, now) {
			continue
		}
		if targets.has(oe.peer) {
			return true, queue
		}
		if visited.mark(oe.peer) {
			queue = append(queue, queueNode{node: oe.peer, depth: nextDepth})
		}
	}
	return false, queue
}

func isActivePass(kind EdgeKind, expiresAt, now int64) bool {
	return kind == EdgePass && (expiresAt == 0 || now < expiresAt)
}

type batchChunkCtx struct {
	pendingBits uint64
	allowedBits uint64
	masks       []bitSet
	targetHits  map[nodeID]uint64
}

func buildBatchChunk(
	snap *Graph,
	ov *overlay,
	appGrants []policyHit,
	hasApp bool,
	serviceRoot string,
	chunk []Item,
) *batchChunkCtx {
	bc := &batchChunkCtx{
		masks:      make([]bitSet, len(chunk)),
		targetHits: make(map[nodeID]uint64, len(chunk)*2),
	}
	for i, item := range chunk {
		m := snap.Scopes.Mask(item.Scope)
		if m.isZero() {
			continue
		}
		if hasApp && !grantsMatchMask(snap, appGrants, m) {
			continue
		}
		targets := ov.matchTargets(item.Target, serviceRoot)
		if targets.n == 0 {
			continue
		}
		bit := uint64(1) << i
		bc.masks[i] = m
		bc.pendingBits |= bit
		for j := range targets.n {
			bc.targetHits[targets.ids[j]] |= bit
		}
	}
	return bc
}

func (e *Engine) evalBatchChunk(
	snap *Graph,
	ov *overlay,
	grants []policyHit,
	appGrants []policyHit,
	hasApp bool,
	serviceRoot string,
	chunk []Item,
	now int64,
) uint64 {
	bc := buildBatchChunk(snap, ov, appGrants, hasApp, serviceRoot, chunk)
	if bc.pendingBits == 0 {
		return 0
	}

	seen := e.borrowMaskTable(ov.nodeCount())
	defer e.returnMaskTable(seen)

	queue := e.seedBatchPhase2(snap, grants, bc, seen)
	if bc.pendingBits == 0 {
		return bc.allowedBits
	}

	for head := 0; head < len(queue) && bc.pendingBits != 0; head++ {
		cur := queue[head]
		m := cur.mask & bc.pendingBits
		if m == 0 || cur.depth >= e.maxDepth {
			continue
		}
		queue = stepBatchPass(snap, ov, cur.node, m, cur.depth+1, now, bc, seen, queue)
	}
	return bc.allowedBits
}

func (e *Engine) seedBatchPhase2(
	snap *Graph,
	grants []policyHit,
	bc *batchChunkCtx,
	seen *maskTable,
) []batchNode {
	policyMask := make(map[uint32]uint64, len(grants))
	queue := make([]batchNode, 0, len(grants))

	for _, g := range grants {
		gm, ok := policyMask[g.policyIdx]
		if !ok {
			gm = projectPolicyMask(snap.Policies[g.policyIdx], bc.pendingBits, bc.masks)
			policyMask[g.policyIdx] = gm
		}
		gm &= bc.pendingBits
		if gm == 0 {
			continue
		}
		if hit := gm & bc.targetHits[g.target]; hit != 0 {
			bc.allowedBits |= hit
			bc.pendingBits &^= hit
			if bc.pendingBits == 0 {
				return queue
			}
		}
		if g.depth < e.maxDepth {
			if added := seen.merge(g.target, gm&bc.pendingBits); added != 0 {
				queue = append(queue, batchNode{node: g.target, mask: added, depth: g.depth})
			}
		}
	}
	return queue
}

func projectPolicyMask(pBits bitSet, pending uint64, masks []bitSet) uint64 {
	var m uint64
	for rem := pending; rem != 0; rem &= rem - 1 {
		i := bits.TrailingZeros64(rem)
		if pBits.intersects(masks[i]) {
			m |= uint64(1) << i
		}
	}
	return m
}

func stepBatchPass(
	snap *Graph,
	ov *overlay,
	cur nodeID,
	m uint64,
	nextDepth int,
	now int64,
	bc *batchChunkCtx,
	seen *maskTable,
	queue []batchNode,
) []batchNode {
	if int(cur) < len(snap.Names) {
		for _, edge := range snap.outSlice(cur) {
			if edge.Kind != EdgePass || (edge.ExpiresAt != 0 && now >= edge.ExpiresAt) {
				continue
			}
			m, queue = applyBatchHit(edge.Peer, m, nextDepth, bc, seen, queue)
			if m == 0 {
				return queue
			}
		}
	}
	for _, oe := range ov.extraOut(cur) {
		if oe.kind != EdgePass || (oe.expiresAt != 0 && now >= oe.expiresAt) {
			continue
		}
		m, queue = applyBatchHit(oe.peer, m, nextDepth, bc, seen, queue)
		if m == 0 {
			return queue
		}
	}
	return queue
}

func applyBatchHit(
	peer nodeID,
	m uint64,
	nextDepth int,
	bc *batchChunkCtx,
	seen *maskTable,
	queue []batchNode,
) (uint64, []batchNode) {
	if hit := m & bc.targetHits[peer]; hit != 0 {
		bc.allowedBits |= hit
		bc.pendingBits &^= hit
		m &= bc.pendingBits
		if m == 0 {
			return 0, queue
		}
	}
	if added := seen.merge(peer, m); added != 0 {
		queue = append(queue, batchNode{node: peer, mask: added, depth: nextDepth})
	}
	return m, queue
}

func (e *Engine) collectScope(
	snap *Graph,
	ov *overlay,
	grants []policyHit,
	mask bitSet,
	serviceRoot string,
	types []string,
	now int64,
) *ScopeResp {
	visited := e.borrowEpochSet(ov.nodeCount())
	defer e.returnEpochSet(visited)

	var qBuf [16]queueNode
	queue := qBuf[:0]
	bucket := make(map[string]map[string]struct{}, len(types))

	for _, g := range grants {
		if !snap.Policies[g.policyIdx].intersects(mask) || !visited.mark(g.target) {
			continue
		}
		if collectNodeType(ov.name(g.target), serviceRoot, types, bucket) {
			return &ScopeResp{Mode: ModeAll}
		}
		if g.depth < e.maxDepth {
			queue = append(queue, queueNode{node: g.target, depth: g.depth})
		}
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.depth >= e.maxDepth {
			continue
		}
		hitAll, nextQ := stepScopePass(snap, ov, cur, now, serviceRoot, types, visited, bucket, queue)
		if hitAll {
			return &ScopeResp{Mode: ModeAll}
		}
		queue = nextQ
	}
	return buildScopeResp(bucket)
}

func stepScopePass(
	snap *Graph,
	ov *overlay,
	cur queueNode,
	now int64,
	serviceRoot string,
	types []string,
	visited *epochSet,
	bucket map[string]map[string]struct{},
	queue []queueNode,
) (bool, []queueNode) {
	nextDepth := cur.depth + 1
	peers := collectActivePassPeers(snap, ov, cur.node, now, visited)
	for _, peer := range peers {
		if collectNodeType(ov.name(peer), serviceRoot, types, bucket) {
			return true, queue
		}
		queue = append(queue, queueNode{node: peer, depth: nextDepth})
	}
	return false, queue
}

func collectActivePassPeers(snap *Graph, ov *overlay, cur nodeID, now int64, visited *epochSet) []nodeID {
	var peers []nodeID
	if int(cur) < len(snap.Names) {
		for _, edge := range snap.outSlice(cur) {
			if isActivePass(edge.Kind, edge.ExpiresAt, now) && visited.mark(edge.Peer) {
				peers = append(peers, edge.Peer)
			}
		}
	}
	for _, oe := range ov.extraOut(cur) {
		if isActivePass(oe.kind, oe.expiresAt, now) && visited.mark(oe.peer) {
			peers = append(peers, oe.peer)
		}
	}
	return peers
}

func collectNodeType(name, serviceRoot string, types []string, bucket map[string]map[string]struct{}) bool {
	if name == serviceRoot {
		return true
	}
	typ, id, ok := strings.Cut(name, ":")
	if !ok || id == "" {
		return false
	}
	for _, want := range types {
		if typ != want {
			continue
		}
		if id == "*" {
			return true
		}
		set := bucket[typ]
		if set == nil {
			set = make(map[string]struct{})
			bucket[typ] = set
		}
		set[id] = struct{}{}
	}
	return false
}

func buildScopeResp(bucket map[string]map[string]struct{}) *ScopeResp {
	if len(bucket) == 0 {
		return &ScopeResp{Mode: ModeNone}
	}
	out := make(map[string][]string, len(bucket))
	for typ, set := range bucket {
		ids := make([]string, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		out[typ] = ids
	}
	return &ScopeResp{Mode: ModeScoped, Targets: out}
}

type policyStart struct {
	target nodeID
	depth  int
}

func (e *Engine) collectTargetScopes(
	snap *Graph,
	ov *overlay,
	grants []policyHit,
	appScopes []string,
	hasApp bool,
	targets []string,
	now int64,
	out map[string][]string,
) {
	uniqueTargets, nodeToTargets := indexUniqueTargets(ov, snap.ServiceRoot, targets)
	startPolicies := groupStartPolicies(grants)
	collected := make([][]string, len(uniqueTargets))

	for start, pIdxs := range startPolicies {
		hitIdxs := e.reachableTargetIndexes(snap, ov, start.target, start.depth, nodeToTargets, now)
		appendTargetRawScopes(snap, collected, hitIdxs, pIdxs)
	}

	for idx, t := range uniqueTargets {
		out[t] = finalizeTargetScopes(collected[idx], appScopes, hasApp)
	}
}

func indexUniqueTargets(ov *overlay, serviceRoot string, targets []string) ([]string, map[nodeID][]int) {
	uniqueTargets := make([]string, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	nodeToTargets := make(map[nodeID][]int, len(targets)*2)
	for _, t := range targets {
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		idx := len(uniqueTargets)
		uniqueTargets = append(uniqueTargets, t)
		ts := ov.matchTargets(t, serviceRoot)
		for j := range ts.n {
			nodeToTargets[ts.ids[j]] = append(nodeToTargets[ts.ids[j]], idx)
		}
	}
	return uniqueTargets, nodeToTargets
}

func groupStartPolicies(grants []policyHit) map[policyStart][]uint32 {
	grouped := make(map[policyStart][]uint32, len(grants))
	for _, g := range grants {
		key := policyStart{target: g.target, depth: g.depth}
		grouped[key] = append(grouped[key], g.policyIdx)
	}
	return grouped
}

func appendTargetRawScopes(snap *Graph, collected [][]string, hitIdxs []int, pIdxs []uint32) {
	for _, idx := range hitIdxs {
		for _, pIdx := range pIdxs {
			collected[idx] = append(collected[idx], snap.PolicyRawScopes[pIdx]...)
		}
	}
}

func finalizeTargetScopes(raw, appScopes []string, hasApp bool) []string {
	scopes := pruneRedundantScopes(raw)
	if hasApp {
		scopes = intersectScopes(scopes, appScopes)
	}
	slices.Sort(scopes)
	if scopes == nil {
		return []string{}
	}
	return scopes
}

func (e *Engine) reachableTargetIndexes(
	snap *Graph,
	ov *overlay,
	start nodeID,
	depth int,
	nodeToTargets map[nodeID][]int,
	now int64,
) []int {
	visited := e.borrowEpochSet(ov.nodeCount())
	defer e.returnEpochSet(visited)

	var qBuf [16]queueNode
	qBuf[0] = queueNode{node: start, depth: depth}
	queue := qBuf[:1]
	visited.mark(start)

	hitSet := make(map[int]struct{})
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for _, tIdx := range nodeToTargets[cur.node] {
			hitSet[tIdx] = struct{}{}
		}
		if cur.depth >= e.maxDepth {
			continue
		}
		nextDepth := cur.depth + 1
		for _, peer := range collectActivePassPeers(snap, ov, cur.node, now, visited) {
			queue = append(queue, queueNode{node: peer, depth: nextDepth})
		}
	}

	out := make([]int, 0, len(hitSet))
	for idx := range hitSet {
		out = append(out, idx)
	}
	return out
}

func collectRawScopes(snap *Graph, grants []policyHit) []string {
	var raw []string
	for _, g := range grants {
		raw = append(raw, snap.PolicyRawScopes[g.policyIdx]...)
	}
	return pruneRedundantScopes(raw)
}

func (e *Engine) allowApp(
	ctx context.Context,
	st *serviceState,
	snap *Graph,
	app string,
	mask bitSet,
	now int64,
) (bool, error) {
	if app == "" {
		return true, nil
	}
	rootID, ok := snap.Nodes[snap.ServiceRoot]
	if !ok {
		return false, nil
	}
	var ov overlay
	ov.init(snap, nil)
	var grantBuf [4]policyHit
	grants, err := e.walkLinks(ctx, st, snap, &ov, app, now, grantBuf[:0])
	if err != nil {
		return false, err
	}
	for _, g := range grants {
		if g.target == rootID && snap.Policies[g.policyIdx].intersects(mask) {
			return true, nil
		}
	}
	return false, nil
}

func (e *Engine) collectAppGrants(
	ctx context.Context,
	st *serviceState,
	snap *Graph,
	app string,
	now int64,
) ([]policyHit, error) {
	rootID, ok := snap.Nodes[snap.ServiceRoot]
	if !ok {
		return nil, nil
	}
	var ov overlay
	ov.init(snap, nil)
	var grantBuf [4]policyHit
	allGrants, err := e.walkLinks(ctx, st, snap, &ov, app, now, grantBuf[:0])
	if err != nil {
		return nil, err
	}
	matched := make([]policyHit, 0, len(allGrants))
	for _, g := range allGrants {
		if g.target == rootID {
			matched = append(matched, g)
		}
	}
	return matched, nil
}

func grantsMatchMask(snap *Graph, grants []policyHit, mask bitSet) bool {
	for _, g := range grants {
		if snap.Policies[g.policyIdx].intersects(mask) {
			return true
		}
	}
	return false
}

func (e *Engine) borrowEpochSet(size int) *epochSet {
	s, _ := e.epochPool.Get().(*epochSet) //nolint:errcheck // pool only stores *epochSet
	s.reset(size)
	return s
}

func (e *Engine) returnEpochSet(s *epochSet) {
	e.epochPool.Put(s)
}

func (e *Engine) borrowMaskTable(size int) *maskTable {
	m, _ := e.maskPool.Get().(*maskTable) //nolint:errcheck // pool only stores *maskTable
	m.reset(size)
	return m
}

func (e *Engine) returnMaskTable(m *maskTable) {
	e.maskPool.Put(m)
}

func validateCheckReq(serviceID string, req CheckReq) error {
	if serviceID == "" || hasWhitespace(serviceID) {
		return fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}
	if !validEntity(req.Actor) {
		return fmt.Errorf("%w: invalid actor %q", ErrInvalidInput, req.Actor)
	}
	if req.App != "" && !validEntity(req.App) {
		return fmt.Errorf("%w: invalid app %q", ErrInvalidInput, req.App)
	}
	if !validScope(req.Scope) {
		return fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, req.Scope)
	}
	if !validEntity(req.Target) {
		return fmt.Errorf("%w: invalid target %q", ErrInvalidInput, req.Target)
	}
	return nil
}

func validateBatchReq(serviceID string, req BatchReq) error {
	if serviceID == "" || hasWhitespace(serviceID) {
		return fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}
	if !validEntity(req.Actor) {
		return fmt.Errorf("%w: invalid actor %q", ErrInvalidInput, req.Actor)
	}
	if req.App != "" && !validEntity(req.App) {
		return fmt.Errorf("%w: invalid app %q", ErrInvalidInput, req.App)
	}
	for i, item := range req.Items {
		if !validScope(item.Scope) {
			return fmt.Errorf("%w: invalid scope at items[%d]: %q", ErrInvalidInput, i, item.Scope)
		}
		if !validEntity(item.Target) {
			return fmt.Errorf("%w: invalid target at items[%d]: %q", ErrInvalidInput, i, item.Target)
		}
	}
	return nil
}

func validateScopeReq(serviceID string, req ScopeReq) error {
	if serviceID == "" || hasWhitespace(serviceID) {
		return fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}
	if !validEntity(req.Actor) {
		return fmt.Errorf("%w: invalid actor %q", ErrInvalidInput, req.Actor)
	}
	if req.App != "" && !validEntity(req.App) {
		return fmt.Errorf("%w: invalid app %q", ErrInvalidInput, req.App)
	}
	if !validScope(req.Scope) {
		return fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, req.Scope)
	}
	if len(req.Types) == 0 {
		return fmt.Errorf("%w: types must not be empty", ErrInvalidInput)
	}
	for _, typ := range req.Types {
		if !validEntityType(typ) {
			return fmt.Errorf("%w: invalid entity type %q", ErrInvalidInput, typ)
		}
	}
	return nil
}

func validateScopesReq(serviceID string, req ScopesReq) error {
	if serviceID == "" || hasWhitespace(serviceID) {
		return fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}
	if !validEntity(req.Actor) {
		return fmt.Errorf("%w: invalid actor %q", ErrInvalidInput, req.Actor)
	}
	if req.App != "" && !validEntity(req.App) {
		return fmt.Errorf("%w: invalid app %q", ErrInvalidInput, req.App)
	}
	for i, target := range req.Targets {
		if !validEntity(target) {
			return fmt.Errorf("%w: invalid target at targets[%d]: %q", ErrInvalidInput, i, target)
		}
	}
	return nil
}
