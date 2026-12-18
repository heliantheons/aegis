package authz

// ovEdge 为请求级临时叠加边（不修改不可变 Graph）。
type ovEdge struct {
	peer      nodeID
	kind      EdgeKind
	policyIdx uint32
	expiresAt int64
	label     string
}

// targetSet 固定容量 3 的栈上命中集合（精确 target、同类型通配 <type>:*、服务根 service:<id>）。
type targetSet struct {
	ids [3]nodeID
	n   int
}

func (s *targetSet) add(id nodeID) {
	for i := range s.n {
		if s.ids[i] == id {
			return
		}
	}
	if s.n < len(s.ids) {
		s.ids[s.n] = id
		s.n++
	}
}

func (s targetSet) has(id nodeID) bool {
	for i := range s.n {
		if s.ids[i] == id {
			return true
		}
	}
	return false
}

// overlay 承载单次请求的临时 edges 与动态节点映射，不修改底层的不可变 Graph。
// 最多 4 个未入骨架的临时节点（例如 user:* 起点或新业务资源）完全内联在栈上，零堆分配。
type overlay struct {
	snap        *Graph
	inlineNames [4]string
	inlineLen   int
	extraNodes  map[string]nodeID
	extraNames  []string
	extraEdges  map[nodeID][]ovEdge
}

func (o *overlay) init(snap *Graph, edges []Edge) {
	o.snap = snap
	if len(edges) == 0 {
		return
	}
	o.extraEdges = make(map[nodeID][]ovEdge, len(edges))
	for _, e := range edges {
		if !validEntity(e.Entity) || !validEntity(e.Target) || e.Entity == e.Target {
			continue
		}
		kind, pid, ok := classifyRelation(e.Relation)
		if !ok {
			continue
		}
		var pIdx uint32
		if kind == EdgePolicy {
			idx, exists := snap.PolicyByName[pid]
			if !exists {
				continue // fail-closed：未知策略边不赋权
			}
			pIdx = idx
		}
		src := o.intern(e.Entity)
		dst := o.intern(e.Target)
		o.extraEdges[src] = append(o.extraEdges[src], ovEdge{
			peer:      dst,
			kind:      kind,
			policyIdx: pIdx,
			expiresAt: e.ExpiresAt,
			label:     e.Relation,
		})
	}
}

func (o *overlay) lookup(name string) (nodeID, bool) {
	if id, ok := o.snap.Nodes[name]; ok {
		return id, true
	}
	base := len(o.snap.Names)
	for i := range o.inlineLen {
		if o.inlineNames[i] == name {
			return nodeID(base + i), true
		}
	}
	if o.extraNodes != nil {
		id, ok := o.extraNodes[name]
		return id, ok
	}
	return 0, false
}

func (o *overlay) intern(name string) nodeID {
	if id, ok := o.lookup(name); ok {
		return id
	}
	base := len(o.snap.Names)
	if o.inlineLen < len(o.inlineNames) {
		idx := o.inlineLen
		o.inlineNames[idx] = name
		o.inlineLen++
		return nodeID(base + idx)
	}
	if o.extraNodes == nil {
		o.extraNodes = make(map[string]nodeID, 4)
	}
	id := nodeID(base + len(o.inlineNames) + len(o.extraNames))
	o.extraNodes[name] = id
	o.extraNames = append(o.extraNames, name)
	return id
}

func (o *overlay) nodeCount() int {
	return len(o.snap.Names) + o.inlineLen + len(o.extraNames)
}

func (o *overlay) name(id nodeID) string {
	base := len(o.snap.Names)
	idx := int(id)
	if idx < base {
		return o.snap.Names[idx]
	}
	rel := idx - base
	if rel < o.inlineLen {
		return o.inlineNames[rel]
	}
	extraIdx := rel - len(o.inlineNames)
	if extraIdx >= 0 && extraIdx < len(o.extraNames) {
		return o.extraNames[extraIdx]
	}
	return ""
}

// matchTargets 构造能命中 target 的有效节点集合（精确节点 + <type>:* + service:<id>）。
func (o *overlay) matchTargets(target, serviceRoot string) targetSet {
	var set targetSet
	if id, ok := o.lookup(target); ok {
		set.add(id)
	}
	if wild := typeWildcard(target); wild != "" && wild != target {
		if id, ok := o.lookup(wild); ok {
			set.add(id)
		}
	}
	if id, ok := o.lookup(serviceRoot); ok {
		set.add(id)
	}
	return set
}

func (o *overlay) extraOut(id nodeID) []ovEdge {
	if o.extraEdges == nil {
		return nil
	}
	return o.extraEdges[id]
}
