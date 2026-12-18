package authz

import (
	"context"
	"fmt"
	"sync"

	"golang.org/x/sync/singleflight"
)

const cacheShards = 64

type cachedEdge struct {
	Relation   string
	Target     string
	PolicyName string
	Kind       EdgeKind
	ExpiresAt  int64
}

type userShard struct {
	mu    sync.RWMutex
	items map[string][]cachedEdge
}

// userCache 64 分片有界用户入口边缓存，配合 singleflight 防止热点击穿。
// 缓存保存原始边字符串（而非 Graph 的 nodeID/PolicyIdx），因此骨架 Graph 重建时无需清空用户缓存。
type userCache struct {
	shards      [cacheShards]userShard
	maxPerShard int
	sf          singleflight.Group
}

func newUserCache(maxSize int) *userCache {
	if maxSize <= 0 {
		maxSize = defaultUserCacheSize
	}
	perShard := max(maxSize/cacheShards, 16)
	c := &userCache{maxPerShard: perShard}
	for i := range c.shards {
		c.shards[i].items = make(map[string][]cachedEdge)
	}
	return c
}

func (c *userCache) get(entity string) ([]cachedEdge, bool) {
	sh := &c.shards[shardIndex(entity)]
	sh.mu.RLock()
	edges, ok := sh.items[entity]
	sh.mu.RUnlock()
	return edges, ok
}

func (c *userCache) set(entity string, raw []Edge) []cachedEdge {
	parsed := parseCachedEdges(raw)
	sh := &c.shards[shardIndex(entity)]
	sh.mu.Lock()
	if _, exists := sh.items[entity]; !exists && len(sh.items) >= c.maxPerShard {
		evictSome(sh.items, max(c.maxPerShard/8, 1))
	}
	sh.items[entity] = parsed
	sh.mu.Unlock()
	return parsed
}

func (c *userCache) evict(entity string) {
	sh := &c.shards[shardIndex(entity)]
	sh.mu.Lock()
	delete(sh.items, entity)
	sh.mu.Unlock()
}

func (c *userCache) clear() {
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		clear(sh.items)
		sh.mu.Unlock()
	}
}

func (c *userCache) prewarm(userEdges map[string][]Edge) {
	for entity, edges := range userEdges {
		c.set(entity, edges)
	}
}

func (c *userCache) getOrLoad(ctx context.Context, serviceID, entity string, loader Loader) ([]cachedEdge, error) {
	if edges, ok := c.get(entity); ok {
		return edges, nil
	}
	val, err, _ := c.sf.Do(entity, func() (any, error) {
		if edges, ok := c.get(entity); ok {
			return edges, nil
		}
		raw, loadErr := loader.LoadUserEdges(ctx, serviceID, entity)
		if loadErr != nil {
			return nil, fmt.Errorf("加载用户入口边失败: %w", loadErr)
		}
		return c.set(entity, raw), nil
	})
	if err != nil {
		return nil, err
	}
	edges, ok := val.([]cachedEdge)
	if !ok {
		return nil, fmt.Errorf("%w: unexpected user cache value type", ErrNotReady)
	}
	return edges, nil
}

func parseCachedEdges(raw []Edge) []cachedEdge {
	if len(raw) == 0 {
		return nil
	}
	out := make([]cachedEdge, 0, len(raw))
	for _, e := range raw {
		if !validEntity(e.Target) || e.Entity == e.Target {
			continue
		}
		kind, pid, ok := classifyRelation(e.Relation)
		if !ok {
			continue
		}
		out = append(out, cachedEdge{
			Relation:   e.Relation,
			Target:     e.Target,
			PolicyName: pid,
			Kind:       kind,
			ExpiresAt:  e.ExpiresAt,
		})
	}
	return out
}

func evictSome(m map[string][]cachedEdge, count int) {
	removed := 0
	for k := range m {
		delete(m, k)
		removed++
		if removed >= count {
			return
		}
	}
}

func shardIndex(key string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	var h uint32 = offset32
	for i := range len(key) {
		h ^= uint32(key[i])
		h *= prime32
	}
	return h & (cacheShards - 1)
}
