package authz

import "strings"

type scopeNode struct {
	bit      int
	children map[string]*scopeNode
}

// ScopeTree 按 '/' 分段的服务内 scope 前缀树。
// 查询时沿路径汇总所有已存在祖先节点（含通配根 '*'）的 bit 构成祖先掩码。
type ScopeTree struct {
	root    *scopeNode
	rootBit int
	count   int
}

func newScopeTree() *ScopeTree {
	return &ScopeTree{
		root:    &scopeNode{bit: -1},
		rootBit: -1,
	}
}

// Mask 计算覆盖目标 scope 的所有祖先 bit 集合（零切片分配）。
// 即使目标 scope 是未在 t_policy 中单独出现过的子路径，也能命中已登记的前缀或 '*'。
func (t *ScopeTree) Mask(scope string) bitSet {
	var mask bitSet
	if t == nil || !validScope(scope) {
		return mask
	}
	if t.rootBit >= 0 {
		mask.set(t.rootBit)
	}
	if scope == "*" {
		return mask
	}

	cur := t.root
	for rest := scope; rest != ""; {
		seg, next, hasSep := strings.Cut(rest, "/")
		if cur.children == nil {
			break
		}
		child := cur.children[seg]
		if child == nil {
			break
		}
		if child.bit >= 0 {
			mask.set(child.bit)
		}
		if !hasSep {
			break
		}
		cur = child
		rest = next
	}
	return mask
}

// Count 返回树中已分配的唯一 scope 位数量。
func (t *ScopeTree) Count() int {
	if t == nil {
		return 0
	}
	return t.count
}

func (t *ScopeTree) insert(scope string) int {
	if scope == "*" {
		if t.rootBit < 0 {
			t.rootBit = t.count
			t.count++
		}
		return t.rootBit
	}

	cur := t.root
	for rest := scope; rest != ""; {
		seg, next, hasSep := strings.Cut(rest, "/")
		if cur.children == nil {
			cur.children = make(map[string]*scopeNode, 4)
		}
		child := cur.children[seg]
		if child == nil {
			child = &scopeNode{bit: -1}
			cur.children[seg] = child
		}
		cur = child
		if !hasSep {
			break
		}
		rest = next
	}
	if cur.bit < 0 {
		cur.bit = t.count
		t.count++
	}
	return cur.bit
}

// matchRawScope 找出 rawScopes 中能覆盖 queryScope 的最具体前缀（供 Explain 展示）。
func matchRawScope(queryScope string, rawScopes []string) string {
	best := ""
	for _, s := range rawScopes {
		if !scopeCovers(s, queryScope) {
			continue
		}
		if best == "" || len(s) > len(best) {
			best = s
		}
	}
	return best
}

func scopeCovers(granted, query string) bool {
	if granted == "*" {
		return true
	}
	if granted == query {
		return true
	}
	if len(granted) >= len(query) {
		return false
	}
	return strings.HasPrefix(query, granted) && query[len(granted)] == '/'
}

// intersectScopes 计算两组 scope 前缀集合的精确语义交集，并裁剪被更宽祖先覆盖的冗余子项。
func intersectScopes(userScopes, appScopes []string) []string {
	if len(userScopes) == 0 || len(appScopes) == 0 {
		return nil
	}
	merged := make([]string, 0, len(userScopes)+len(appScopes))
	for _, u := range userScopes {
		if coveredByAny(appScopes, u) {
			merged = append(merged, u)
		}
	}
	for _, a := range appScopes {
		if coveredByAny(userScopes, a) {
			merged = append(merged, a)
		}
	}
	return pruneRedundantScopes(merged)
}

func coveredByAny(granted []string, query string) bool {
	for _, g := range granted {
		if scopeCovers(g, query) {
			return true
		}
	}
	return false
}

// pruneRedundantScopes 去除重复项及已被父前缀（或 '*'）覆盖的子路径，返回有序切片。
func pruneRedundantScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(scopes))
	unique := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s == "*" {
			return []string{"*"}
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			unique = append(unique, s)
		}
	}

	out := make([]string, 0, len(unique))
	for _, s := range unique {
		redundant := false
		for _, other := range unique {
			if other != s && scopeCovers(other, s) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, s)
		}
	}
	return out
}
