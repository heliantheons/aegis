package authz

import (
	"context"
	"fmt"
	"slices"
)

type traceEdge struct {
	peer      nodeID
	kind      EdgeKind
	policyIdx uint32
	label     string
	overlay   bool
}

type explainState struct {
	engine      *Engine
	st          *serviceState
	snap        *Graph
	ov          *overlay
	scope       string
	mask        bitSet
	target      string
	wildType    string
	serviceRoot string
	now         int64
	expired     int
	paths       []ExplainPath
}

// Explain 在线上同一份内存 Graph + userCache 上执行不剪枝的诊断遍历，
// 返回全部命中链路与阻断原因，供管理端测试与权限裁剪。
func (e *Engine) Explain(ctx context.Context, serviceID string, req ExplainReq) (*ExplainResp, error) {
	if err := validateCheckReq(serviceID, CheckReq(req)); err != nil {
		return nil, err
	}
	st, snap, err := e.getGraph(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	now := e.now().Unix()

	resp := &ExplainResp{
		Seq:        snap.Seq,
		AppAllowed: true,
	}

	mask := snap.Scopes.Mask(req.Scope)
	if mask.isZero() {
		resp.Reason = fmt.Sprintf("no policy in service %q covers scope %q", serviceID, req.Scope)
		return resp, nil
	}

	appOK, err := e.allowApp(ctx, st, snap, req.App, mask, now)
	if err != nil {
		return nil, err
	}
	resp.AppAllowed = appOK

	var ov overlay
	ov.init(snap, req.Edges)
	startID, ok := ov.lookup(req.Actor)
	if !ok {
		if !isUserEntity(req.Actor) {
			resp.Reason = fmt.Sprintf("actor %q has no outgoing edges", req.Actor)
			return resp, nil
		}
		startID = ov.intern(req.Actor)
	}

	ex := &explainState{
		engine:      e,
		st:          st,
		snap:        snap,
		ov:          &ov,
		scope:       req.Scope,
		mask:        mask,
		target:      req.Target,
		wildType:    typeWildcard(req.Target),
		serviceRoot: snap.ServiceRoot,
		now:         now,
	}

	inPath := make(map[nodeID]bool, 8)
	inPath[startID] = true
	if err := ex.dfsPhase1(ctx, startID, nil, inPath); err != nil {
		return nil, err
	}

	resp.Paths = ex.paths
	resp.ExpiredEdges = ex.expired
	resp.Allowed = len(ex.paths) > 0 && appOK
	resp.Reason = explainReason(resp)
	return resp, nil
}

func (x *explainState) dfsPhase1(ctx context.Context, cur nodeID, hops []PathHop, inPath map[nodeID]bool) error {
	if len(x.paths) >= defaultMaxPaths || len(hops) >= x.engine.maxDepth {
		return nil
	}

	edges, err := x.outEdgesPhase1(ctx, cur)
	if err != nil {
		return err
	}
	curName := x.ov.name(cur)

	for _, te := range edges {
		if len(x.paths) >= defaultMaxPaths {
			return nil
		}
		hop := PathHop{
			Entity:   curName,
			Relation: te.label,
			Target:   x.ov.name(te.peer),
			Kind:     te.kind,
			Overlay:  te.overlay,
		}
		switch te.kind {
		case EdgeLink:
			if inPath[te.peer] {
				continue
			}
			inPath[te.peer] = true
			if err := x.dfsPhase1(ctx, te.peer, append(hops, hop), inPath); err != nil {
				return err
			}
			delete(inPath, te.peer)
		case EdgePolicy:
			if !x.snap.Policies[te.policyIdx].intersects(x.mask) {
				continue
			}
			pid := x.snap.PolicyNames[te.policyIdx]
			matched := matchRawScope(x.scope, x.snap.PolicyRawScopes[te.policyIdx])
			p2Path := make(map[nodeID]bool, 8)
			p2Path[te.peer] = true
			x.dfsPhase2(te.peer, pid, matched, append(hops, hop), p2Path)
		case EdgePass:
			// 相位 1 忽略 '*'
		}
	}
	return nil
}

func (x *explainState) dfsPhase2(
	cur nodeID,
	policyID, matchedScope string,
	hops []PathHop,
	inPath map[nodeID]bool,
) {
	if len(x.paths) >= defaultMaxPaths {
		return
	}

	curName := x.ov.name(cur)
	if hit, wild := x.matchTargetName(curName); hit {
		x.paths = append(x.paths, ExplainPath{
			PolicyID:     policyID,
			MatchedScope: matchedScope,
			WildcardRoot: wild,
			Hops:         slices.Clone(hops),
		})
	}
	if len(hops) >= x.engine.maxDepth {
		return
	}

	for _, te := range x.outEdgesPhase2(cur) {
		if len(x.paths) >= defaultMaxPaths {
			return
		}
		if inPath[te.peer] {
			continue
		}
		hop := PathHop{
			Entity:   curName,
			Relation: te.label,
			Target:   x.ov.name(te.peer),
			Kind:     EdgePass,
			Overlay:  te.overlay,
		}
		inPath[te.peer] = true
		x.dfsPhase2(te.peer, policyID, matchedScope, append(hops, hop), inPath)
		delete(inPath, te.peer)
	}
}

func (x *explainState) outEdgesPhase1(ctx context.Context, cur nodeID) ([]traceEdge, error) {
	out := x.outSkeletonPhase1(cur, nil)
	out, err := x.outUserPhase1(ctx, cur, out)
	if err != nil {
		return nil, err
	}
	return x.outOverlayPhase1(cur, out), nil
}

func (x *explainState) outSkeletonPhase1(cur nodeID, out []traceEdge) []traceEdge {
	if int(cur) >= len(x.snap.Names) {
		return out
	}
	edges := x.snap.outSlice(cur)
	labels := x.snap.outLabels(cur)
	for i, edge := range edges {
		if edge.Kind == EdgePass || x.isExpired(edge.ExpiresAt) {
			continue
		}
		out = append(out, traceEdge{
			peer:      edge.Peer,
			kind:      edge.Kind,
			policyIdx: edge.PolicyIdx,
			label:     labels[i],
		})
	}
	return out
}

func (x *explainState) outUserPhase1(ctx context.Context, cur nodeID, out []traceEdge) ([]traceEdge, error) {
	name := x.ov.name(cur)
	if !isUserEntity(name) {
		return out, nil
	}
	uEdges, err := x.st.users.getOrLoad(ctx, x.snap.ServiceID, name, x.engine.loader)
	if err != nil {
		return nil, err
	}
	for _, ue := range uEdges {
		if ue.Kind == EdgePass || x.isExpired(ue.ExpiresAt) {
			continue
		}
		pIdx, ok := x.lookupUserPolicy(ue)
		if !ok {
			continue
		}
		out = append(out, traceEdge{
			peer:      x.ov.intern(ue.Target),
			kind:      ue.Kind,
			policyIdx: pIdx,
			label:     ue.Relation,
		})
	}
	return out, nil
}

func (x *explainState) outOverlayPhase1(cur nodeID, out []traceEdge) []traceEdge {
	for _, oe := range x.ov.extraOut(cur) {
		if oe.kind == EdgePass || x.isExpired(oe.expiresAt) {
			continue
		}
		out = append(out, traceEdge{
			peer:      oe.peer,
			kind:      oe.kind,
			policyIdx: oe.policyIdx,
			label:     oe.label,
			overlay:   true,
		})
	}
	return out
}

func (x *explainState) lookupUserPolicy(ue cachedEdge) (uint32, bool) {
	if ue.Kind != EdgePolicy {
		return 0, true
	}
	idx, ok := x.snap.PolicyByName[ue.PolicyName]
	return idx, ok
}

func (x *explainState) isExpired(expiresAt int64) bool {
	if expiresAt != 0 && x.now >= expiresAt {
		x.expired++
		return true
	}
	return false
}

func (x *explainState) outEdgesPhase2(cur nodeID) []traceEdge {
	var out []traceEdge
	if int(cur) < len(x.snap.Names) {
		edges := x.snap.outSlice(cur)
		labels := x.snap.outLabels(cur)
		for i, edge := range edges {
			if edge.Kind != EdgePass {
				continue
			}
			if edge.ExpiresAt != 0 && x.now >= edge.ExpiresAt {
				x.expired++
				continue
			}
			out = append(out, traceEdge{
				peer:  edge.Peer,
				kind:  EdgePass,
				label: labels[i],
			})
		}
	}
	for _, oe := range x.ov.extraOut(cur) {
		if oe.kind != EdgePass {
			continue
		}
		if oe.expiresAt != 0 && x.now >= oe.expiresAt {
			x.expired++
			continue
		}
		out = append(out, traceEdge{
			peer:    oe.peer,
			kind:    EdgePass,
			label:   oe.label,
			overlay: true,
		})
	}
	return out
}

func (x *explainState) matchTargetName(name string) (bool, string) {
	if name == x.target {
		return true, ""
	}
	if name == x.wildType && x.wildType != "" {
		return true, x.wildType
	}
	if name == x.serviceRoot {
		return true, x.serviceRoot
	}
	return false, ""
}

func explainReason(resp *ExplainResp) string {
	if resp.Allowed {
		return ""
	}
	if !resp.AppAllowed {
		if len(resp.Paths) > 0 {
			return "actor has matching path(s), but caller app capability does not cover scope"
		}
		return "caller app capability does not cover scope and actor has no matching path"
	}
	if resp.ExpiredEdges > 0 {
		return fmt.Sprintf("no active path matched (%d expired edge(s) skipped)", resp.ExpiredEdges)
	}
	return "no matching path from actor to target for scope"
}
