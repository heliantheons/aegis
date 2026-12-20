package authz

import (
	"fmt"
	"slices"
	"strings"
)

type nodeID uint32

// graphEdge 为 CSR 邻接表中的紧凑有向边（64 位对齐占 24 字节，绝不内联策略位图）。
type graphEdge struct {
	Peer      nodeID
	Kind      EdgeKind
	_         [3]byte
	PolicyIdx uint32
	ExpiresAt int64
}

// Graph 表示单个服务的不可变内存权限骨架快照。
type Graph struct {
	ServiceID   string
	ServiceRoot string
	Seq         uint64

	Nodes map[string]nodeID
	Names []string

	Scopes *ScopeTree

	Policies        []bitSet
	PolicyByName    map[string]uint32
	PolicyNames     []string
	PolicyRawScopes [][]string

	OutOffsets []uint32
	OutEdges   []graphEdge
	EdgeLabels []string
}

// BuildGraph 编译单个服务的策略位图与 CSR 有向图快照。
// 会对 t_policy 中的 @<policy_id> 引用执行环检测与存在性校验。
func BuildGraph(serviceID string, seq uint64, policies []Policy, edges []Edge) (*Graph, error) {
	if serviceID == "" || hasWhitespace(serviceID) {
		return nil, fmt.Errorf("%w: invalid service_id", ErrInvalidInput)
	}

	g := &Graph{
		ServiceID:    serviceID,
		ServiceRoot:  servicePrefix + serviceID,
		Seq:          seq,
		Scopes:       newScopeTree(),
		Nodes:        make(map[string]nodeID, len(edges)+1),
		PolicyByName: make(map[string]uint32, len(policies)),
	}

	if err := g.compilePolicies(policies); err != nil {
		return nil, err
	}
	if err := g.buildCSR(edges); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *Graph) outSlice(id nodeID) []graphEdge {
	if int(id)+1 >= len(g.OutOffsets) {
		return nil
	}
	return g.OutEdges[g.OutOffsets[id]:g.OutOffsets[id+1]]
}

func (g *Graph) outLabels(id nodeID) []string {
	if int(id)+1 >= len(g.OutOffsets) {
		return nil
	}
	return g.EdgeLabels[g.OutOffsets[id]:g.OutOffsets[id+1]]
}

func (g *Graph) compilePolicies(policies []Policy) error {
	if len(policies) == 0 {
		return nil
	}

	byName := make(map[string]int, len(policies))
	g.Policies = make([]bitSet, len(policies))
	g.PolicyNames = make([]string, len(policies))
	g.PolicyRawScopes = make([][]string, len(policies))

	for i, p := range policies {
		if !validPolicyID(p.ID) {
			return fmt.Errorf("%w: invalid policy_id %q", ErrInvalidInput, p.ID)
		}
		if _, dup := byName[p.ID]; dup {
			return fmt.Errorf("%w: duplicate policy_id %q", ErrInvalidInput, p.ID)
		}
		byName[p.ID] = i
		g.PolicyByName[p.ID] = uint32(i)
		g.PolicyNames[i] = p.ID
	}

	// 三色 DFS：0=未访问, 1=访问中（栈内）, 2=已完成
	state := make([]uint8, len(policies))
	for i := range policies {
		if state[i] == 0 {
			if err := g.resolvePolicy(i, policies, byName, state); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *Graph) resolvePolicy(idx int, policies []Policy, byName map[string]int, state []uint8) error {
	state[idx] = 1
	var bits bitSet
	rawSet := make(map[string]struct{}, len(policies[idx].Scopes))

	for _, entry := range policies[idx].Scopes {
		if strings.HasPrefix(entry, "@") {
			if err := g.mergePolicyRef(policies[idx].ID, entry[1:], policies, byName, state, &bits, rawSet); err != nil {
				return err
			}
			continue
		}
		if !validScope(entry) {
			return fmt.Errorf("%w: invalid scope %q in policy %q", ErrInvalidInput, entry, policies[idx].ID)
		}
		bits.set(g.Scopes.insert(entry))
		rawSet[entry] = struct{}{}
	}

	rawList := make([]string, 0, len(rawSet))
	for s := range rawSet {
		rawList = append(rawList, s)
	}
	slices.Sort(rawList)

	g.Policies[idx] = bits
	g.PolicyRawScopes[idx] = rawList
	state[idx] = 2
	return nil
}

func (g *Graph) mergePolicyRef(
	parentID, refID string,
	policies []Policy,
	byName map[string]int,
	state []uint8,
	bits *bitSet,
	rawSet map[string]struct{},
) error {
	refIdx, ok := byName[refID]
	if !ok {
		return fmt.Errorf("%w: policy %q references missing @%s", ErrUnknownPolicy, parentID, refID)
	}
	if state[refIdx] == 1 {
		return fmt.Errorf("%w: %s -> %s", ErrPolicyCycle, parentID, refID)
	}
	if state[refIdx] == 0 {
		if err := g.resolvePolicy(refIdx, policies, byName, state); err != nil {
			return err
		}
	}
	bits.or(g.Policies[refIdx])
	for _, rs := range g.PolicyRawScopes[refIdx] {
		rawSet[rs] = struct{}{}
	}
	return nil
}

type parsedEdge struct {
	src       nodeID
	dst       nodeID
	kind      EdgeKind
	policyIdx uint32
	expiresAt int64
	label     string
}

func (g *Graph) buildCSR(edges []Edge) error {
	parsed := make([]parsedEdge, 0, len(edges))
	for _, e := range edges {
		if !validEntity(e.Entity) || !validEntity(e.Target) || e.Entity == e.Target {
			return fmt.Errorf("%w: invalid edge %q -[%s]-> %q", ErrInvalidInput, e.Entity, e.Relation, e.Target)
		}
		kind, pid, ok := classifyRelation(e.Relation)
		if !ok {
			return fmt.Errorf("%w: invalid relation %q", ErrInvalidInput, e.Relation)
		}
		var pIdx uint32
		if kind == EdgePolicy {
			idx, exists := g.PolicyByName[pid]
			if !exists {
				return fmt.Errorf("%w: edge %q -> %q references %q", ErrUnknownPolicy, e.Entity, e.Target, e.Relation)
			}
			pIdx = idx
		}

		src := g.intern(e.Entity)
		dst := g.intern(e.Target)
		parsed = append(parsed, parsedEdge{
			src:       src,
			dst:       dst,
			kind:      kind,
			policyIdx: pIdx,
			expiresAt: e.ExpiresAt,
			label:     e.Relation,
		})
	}

	nodeCount := len(g.Names)
	g.OutOffsets = make([]uint32, nodeCount+1)
	for _, pe := range parsed {
		g.OutOffsets[pe.src+1]++
	}
	for i := 1; i <= nodeCount; i++ {
		g.OutOffsets[i] += g.OutOffsets[i-1]
	}

	g.OutEdges = make([]graphEdge, len(parsed))
	g.EdgeLabels = make([]string, len(parsed))
	cursor := make([]uint32, nodeCount)
	copy(cursor, g.OutOffsets[:nodeCount])

	for _, pe := range parsed {
		pos := cursor[pe.src]
		cursor[pe.src]++
		g.OutEdges[pos] = graphEdge{
			Peer:      pe.dst,
			Kind:      pe.kind,
			PolicyIdx: pe.policyIdx,
			ExpiresAt: pe.expiresAt,
		}
		g.EdgeLabels[pos] = pe.label
	}
	return nil
}

func (g *Graph) intern(name string) nodeID {
	if id, ok := g.Nodes[name]; ok {
		return id
	}
	id := nodeID(len(g.Names))
	g.Nodes[name] = id
	g.Names = append(g.Names, name)
	return id
}
