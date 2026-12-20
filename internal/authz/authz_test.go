package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memLoader struct {
	mu          sync.RWMutex
	services    map[string]*SnapshotData
	userEdges   map[string]map[string][]Edge
	changes     map[string][]Change
	needReload  map[string]bool
	loadCalls   atomic.Int64
	userCalls   atomic.Int64
	loadErr     error
	userLoadErr error
}

func newMemLoader() *memLoader {
	return &memLoader{
		services:   make(map[string]*SnapshotData),
		userEdges:  make(map[string]map[string][]Edge),
		changes:    make(map[string][]Change),
		needReload: make(map[string]bool),
	}
}

func (l *memLoader) LoadService(_ context.Context, serviceID string) (*SnapshotData, error) {
	l.loadCalls.Add(1)
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.loadErr != nil {
		return nil, l.loadErr
	}
	data, ok := l.services[serviceID]
	if !ok {
		return &SnapshotData{}, nil
	}
	return data, nil
}

func (l *memLoader) LoadUserEdges(_ context.Context, serviceID, entity string) ([]Edge, error) {
	l.userCalls.Add(1)
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.userLoadErr != nil {
		return nil, l.userLoadErr
	}
	svc := l.userEdges[serviceID]
	if svc == nil {
		return nil, nil
	}
	return slices.Clone(svc[entity]), nil
}

func (l *memLoader) ListChanges(_ context.Context, serviceID string, afterSeq uint64) ([]Change, bool, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.needReload[serviceID] {
		return nil, true, nil
	}
	var out []Change
	for _, ch := range l.changes[serviceID] {
		if ch.Seq > afterSeq {
			out = append(out, ch)
		}
	}
	return out, false, nil
}

func (l *memLoader) setService(serviceID string, data *SnapshotData, userEdges map[string][]Edge) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.services[serviceID] = data
	l.userEdges[serviceID] = userEdges
}

func sampleHermesFixture() (*SnapshotData, map[string][]Edge) {
	policies := []Policy{
		{ID: "super", Scopes: []string{"*"}},
		{ID: "domain_developer", Scopes: []string{"domain/application/create", "app/code"}},
		{ID: "app_developer", Scopes: []string{"app/code"}},
		{ID: "domain_admin", Scopes: []string{"domain/application/create", "domain/delete"}},
		{ID: "senior_dev", Scopes: []string{"@domain_developer", "@domain_admin"}},
		{ID: "team_admin", Scopes: []string{"team/member/write"}},
		{ID: "atlas_cap", Scopes: []string{"domain/application", "app/code", "team/member"}},
	}
	skeleton := []Edge{
		{Entity: "team:dev_leads", Relation: "members", Target: "team:dev"},
		{Entity: "team:dev_leads", Relation: "@team_admin", Target: "team:dev"},
		{Entity: "team:dev", Relation: "in_dept", Target: "dept:eng"},
		{Entity: "team:dev", Relation: "@domain_developer", Target: "domain:platform"},
		{Entity: "dept:eng", Relation: "@domain_admin", Target: "domain:consumer"},
		{Entity: "domain:platform", Relation: "*", Target: "app:atlas"},
		{Entity: "app:atlas", Relation: "@atlas_cap", Target: "service:hermes"},
		// 环路测试：Phase 1 环与 Phase 2 环
		{Entity: "team:loop_a", Relation: "members", Target: "team:loop_b"},
		{Entity: "team:loop_b", Relation: "members", Target: "team:loop_a"},
		{Entity: "node:p2_a", Relation: "*", Target: "node:p2_b"},
		{Entity: "node:p2_b", Relation: "*", Target: "node:p2_a"},
	}
	users := map[string][]Edge{
		"user:u1":        {{Entity: "user:u1", Relation: "members", Target: "team:dev"}},
		"user:lead":      {{Entity: "user:lead", Relation: "members", Target: "team:dev_leads"}},
		"user:hr":        {{Entity: "user:hr", Relation: "@team_admin", Target: "team:dev"}},
		"user:u2":        {{Entity: "user:u2", Relation: "@app_developer", Target: "app:solo"}}, // app:solo 不在骨架中
		"user:u3":        {{Entity: "user:u3", Relation: "@domain_admin", Target: "domain:platform"}},
		"user:senior":    {{Entity: "user:senior", Relation: "@senior_dev", Target: "domain:platform"}},
		"user:root":      {{Entity: "user:root", Relation: "@super", Target: "service:hermes"}},
		"user:typeadmin": {{Entity: "user:typeadmin", Relation: "@domain_admin", Target: "domain:*"}},
		"user:wildp1":    {{Entity: "user:wildp1", Relation: "*", Target: "team:dev"}}, // Phase 1 应忽略 *
		"user:loop": {
			{Entity: "user:loop", Relation: "members", Target: "team:loop_a"},
			{Entity: "user:loop", Relation: "@app_developer", Target: "node:p2_a"},
		},
		"user:dual": {
			{Entity: "user:dual", Relation: "members", Target: "team:dev"},
			{Entity: "user:dual", Relation: "@domain_admin", Target: "domain:platform"},
		},
	}
	return &SnapshotData{
		Seq:           10,
		Policies:      policies,
		SkeletonEdges: skeleton,
	}, users
}

func TestScopeTreeMask(t *testing.T) {
	t.Parallel()

	tree := newScopeTree()
	bitStar := tree.insert("*")
	bitAppCode := tree.insert("app/code")
	bitDebug := tree.insert("app/code/debug")
	bitCreate := tree.insert("domain/application/create")

	tests := []struct {
		name      string
		query     string
		wantMatch []int
		wantMiss  []int
	}{
		{
			name:      "unseen deep leaf matches ancestor prefix and star",
			query:     "app/code/deploy",
			wantMatch: []int{bitStar, bitAppCode},
			wantMiss:  []int{bitDebug, bitCreate},
		},
		{
			name:      "exact leaf matches self and all ancestors",
			query:     "app/code/debug",
			wantMatch: []int{bitStar, bitAppCode, bitDebug},
			wantMiss:  []int{bitCreate},
		},
		{
			name:      "parent query not covered by child bit",
			query:     "app/code",
			wantMatch: []int{bitStar, bitAppCode},
			wantMiss:  []int{bitDebug},
		},
		{
			name:      "segment boundary prevents prefix bleed",
			query:     "app/coder",
			wantMatch: []int{bitStar},
			wantMiss:  []int{bitAppCode, bitDebug},
		},
		{
			name:      "invalid scope yields zero mask",
			query:     "/bad/path",
			wantMatch: nil,
			wantMiss:  []int{bitStar, bitAppCode},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mask := tree.Mask(tt.query)
			for _, b := range tt.wantMatch {
				var probe bitSet
				probe.set(b)
				if !mask.intersects(probe) {
					t.Fatalf("Mask(%q) missing expected bit %d", tt.query, b)
				}
			}
			for _, b := range tt.wantMiss {
				var probe bitSet
				probe.set(b)
				if mask.intersects(probe) {
					t.Fatalf("Mask(%q) unexpectedly matched bit %d", tt.query, b)
				}
			}
		})
	}
}

func TestBitSetWide(t *testing.T) {
	t.Parallel()

	var a, b bitSet
	for i := 0; i < 300; i += 3 {
		a.set(i)
	}
	b.set(255) // 255 = 3 * 85，落在 extra 切片区间
	if !a.intersects(b) {
		t.Fatalf("expected wide bitSets to intersect at bit 255")
	}

	var c bitSet
	c.set(256)
	if a.intersects(c) {
		t.Fatalf("expected wide bitSets not to intersect at bit 256")
	}

	var merged bitSet
	merged.or(a)
	merged.or(c)
	if !merged.intersects(c) || !merged.intersects(b) {
		t.Fatalf("merged wide bitSet missing bits")
	}
}

func TestBuildGraphErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		policies []Policy
		edges    []Edge
		wantErr  error
	}{
		{
			name:     "self cycle in policy",
			policies: []Policy{{ID: "a", Scopes: []string{"@a"}}},
			wantErr:  ErrPolicyCycle,
		},
		{
			name: "three-node policy cycle",
			policies: []Policy{
				{ID: "a", Scopes: []string{"@b"}},
				{ID: "b", Scopes: []string{"@c"}},
				{ID: "c", Scopes: []string{"@a"}},
			},
			wantErr: ErrPolicyCycle,
		},
		{
			name:     "unknown policy ref in policy",
			policies: []Policy{{ID: "a", Scopes: []string{"@missing"}}},
			wantErr:  ErrUnknownPolicy,
		},
		{
			name:     "unknown policy ref in edge",
			policies: []Policy{{ID: "a", Scopes: []string{"app/code"}}},
			edges:    []Edge{{Entity: "team:dev", Relation: "@missing", Target: "app:atlas"}},
			wantErr:  ErrUnknownPolicy,
		},
		{
			name:    "self loop edge",
			edges:   []Edge{{Entity: "team:dev", Relation: "members", Target: "team:dev"}},
			wantErr: ErrInvalidInput,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := BuildGraph("hermes", 1, tt.policies, tt.edges)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("BuildGraph() err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestCheckTwoPhaseAndBoundaries(t *testing.T) {
	t.Parallel()

	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()

	tests := []struct {
		name string
		req  CheckReq
		want bool
	}{
		{
			name: "domain developer can create app in domain",
			req:  CheckReq{Actor: "user:u1", Scope: "domain/application/create", Target: "domain:platform"},
			want: true,
		},
		{
			name: "domain developer inherits unseen child scope via star pass to app",
			req:  CheckReq{Actor: "user:u1", Scope: "app/code/deploy", Target: "app:atlas"},
			want: true,
		},
		{
			name: "domain developer reaches parent dept consumer admin via phase1 aggregate",
			req:  CheckReq{Actor: "user:u1", Scope: "domain/delete", Target: "domain:consumer"},
			want: true,
		},
		{
			name: "domain developer cannot delete platform domain",
			req:  CheckReq{Actor: "user:u1", Scope: "domain/delete", Target: "domain:platform"},
			want: false,
		},
		{
			name: "lead inherits team_admin on team:dev and domain_developer on domain:platform",
			req:  CheckReq{Actor: "user:lead", Scope: "team/member/write", Target: "team:dev"},
			want: true,
		},
		{
			name: "hr manages team:dev itself",
			req:  CheckReq{Actor: "user:hr", Scope: "team/member/write", Target: "team:dev"},
			want: true,
		},
		{
			name: "hr MUST NOT inherit team:dev domain_developer (no phase2 -> policy jump)",
			req:  CheckReq{Actor: "user:hr", Scope: "domain/application/create", Target: "domain:platform"},
			want: false,
		},
		{
			name: "hr MUST NOT leak upward along team:dev -in_dept-> dept:eng",
			req:  CheckReq{Actor: "user:hr", Scope: "domain/delete", Target: "domain:consumer"},
			want: false,
		},
		{
			name: "direct user grant on node absent from skeleton",
			req:  CheckReq{Actor: "user:u2", Scope: "app/code/debug", Target: "app:solo"},
			want: true,
		},
		{
			name: "single app developer cannot create app on domain",
			req:  CheckReq{Actor: "user:u2", Scope: "domain/application/create", Target: "domain:platform"},
			want: false,
		},
		{
			name: "domain admin cannot debug app code (developer > admin on code)",
			req:  CheckReq{Actor: "user:u3", Scope: "app/code/debug", Target: "app:atlas"},
			want: false,
		},
		{
			name: "composed senior_dev policy covers both developer and admin scopes",
			req:  CheckReq{Actor: "user:senior", Scope: "domain/delete", Target: "domain:platform"},
			want: true,
		},
		{
			name: "superadmin on service root matches unseen brand-new resource",
			req:  CheckReq{Actor: "user:root", Scope: "anything/at/all", Target: "domain:brand-new"},
			want: true,
		},
		{
			name: "type wildcard domain:* matches any domain",
			req:  CheckReq{Actor: "user:typeadmin", Scope: "domain/delete", Target: "domain:any-id"},
			want: true,
		},
		{
			name: "type wildcard domain:* does NOT match app",
			req:  CheckReq{Actor: "user:typeadmin", Scope: "domain/delete", Target: "app:atlas"},
			want: false,
		},
		{
			name: "star edge ignored in phase1",
			req:  CheckReq{Actor: "user:wildp1", Scope: "domain/application/create", Target: "domain:platform"},
			want: false,
		},
		{
			name: "cycles in phase1 and phase2 terminate safely",
			req:  CheckReq{Actor: "user:loop", Scope: "app/code/debug", Target: "node:missing"},
			want: false,
		},
		{
			name: "request overlay bridges dynamic business resource",
			req: CheckReq{
				Actor:  "user:u1",
				Scope:  "app/code/debug",
				Target: "recipe:998877",
				Edges: []Edge{
					{Entity: "domain:platform", Relation: "*", Target: "recipe:998877"},
				},
			},
			want: true,
		},
		{
			name: "request overlay dynamic policy grant for owner_id",
			req: CheckReq{
				Actor:  "user:u2",
				Scope:  "app/code/edit",
				Target: "recipe:998877",
				Edges: []Edge{
					{Entity: "user:u2", Relation: "@app_developer", Target: "recipe:998877"},
				},
			},
			want: true,
		},
		{
			name: "app capability ceiling allows covered scope",
			req:  CheckReq{Actor: "user:root", App: "app:atlas", Scope: "app/code/debug", Target: "app:atlas"},
			want: true,
		},
		{
			name: "app capability ceiling blocks uncovered scope even for root",
			req:  CheckReq{Actor: "user:root", App: "app:atlas", Scope: "domain/delete", Target: "domain:platform"},
			want: false,
		},
		{
			name: "unknown caller app fails closed",
			req:  CheckReq{Actor: "user:root", App: "app:evil", Scope: "app/code/debug", Target: "app:atlas"},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := engine.Check(ctx, "hermes", tt.req)
			if err != nil {
				t.Fatalf("Check() unexpected err: %v", err)
			}
			if got != tt.want {
				t.Fatalf("Check() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckTTLExpiryRealtime(t *testing.T) {
	t.Parallel()

	now := time.Unix(1000, 0)
	var mu sync.RWMutex
	clock := func() time.Time {
		mu.RLock()
		defer mu.RUnlock()
		return now
	}

	loader := newMemLoader()
	loader.setService("hermes", &SnapshotData{
		Seq:      1,
		Policies: []Policy{{ID: "dev", Scopes: []string{"app/code"}}},
	}, map[string][]Edge{
		"user:temp": {
			{Entity: "user:temp", Relation: "@dev", Target: "app:atlas", ExpiresAt: 1060},
		},
	})

	engine := NewEngine(loader, WithNowFunc(clock))
	ctx := context.Background()
	req := CheckReq{Actor: "user:temp", Scope: "app/code/debug", Target: "app:atlas"}

	allowed, err := engine.Check(ctx, "hermes", req)
	if err != nil || !allowed {
		t.Fatalf("before expiry: Check() = (%v, %v), want (true, nil)", allowed, err)
	}

	// 时钟推进到过期点，无需清缓存即实时失效
	mu.Lock()
	now = time.Unix(1060, 0)
	mu.Unlock()

	allowed, err = engine.Check(ctx, "hermes", req)
	if err != nil || allowed {
		t.Fatalf("at expiry: Check() = (%v, %v), want (false, nil)", allowed, err)
	}
}

func TestBatchCheckMultiChunk(t *testing.T) {
	t.Parallel()

	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()

	// 构造 130 个检查项（跨 3 个 64 位分块）
	items := make([]Item, 130)
	want := make(map[string]map[string]bool)
	for i := range items {
		var item Item
		var allowed bool
		switch i % 4 {
		case 0:
			item = Item{Scope: fmt.Sprintf("domain/application/create_%d", i), Target: "domain:platform"}
			allowed = false
			if i == 0 {
				item.Scope = "domain/application/create"
				allowed = true
			}
		case 1:
			item = Item{Scope: "domain/delete", Target: "domain:platform"}
			allowed = false
		case 2:
			item = Item{Scope: fmt.Sprintf("app/code/deploy_%d", i), Target: "app:atlas"}
			allowed = true
		case 3:
			item = Item{Scope: fmt.Sprintf("app/code/debug_%d", i), Target: "recipe:dynamic"}
			allowed = true
		}
		items[i] = item
		if want[item.Target] == nil {
			want[item.Target] = make(map[string]bool)
		}
		want[item.Target][item.Scope] = allowed
	}

	got, err := engine.BatchCheck(ctx, "hermes", BatchReq{
		Actor: "user:u1",
		App:   "app:atlas",
		Edges: []Edge{{Entity: "domain:platform", Relation: "*", Target: "recipe:dynamic"}},
		Items: items,
	})
	if err != nil {
		t.Fatalf("BatchCheck() err = %v", err)
	}
	for target, scopes := range want {
		for scope, w := range scopes {
			if got.Results[target][scope] != w {
				t.Fatalf("Results[%q][%q] = %v, want %v", target, scope, got.Results[target][scope], w)
			}
		}
	}
	if calls := loader.userCalls.Load(); calls != 1 {
		t.Fatalf("BatchCheck loaded user edges %d times, want 1", calls)
	}
}

func TestScope(t *testing.T) {
	t.Parallel()

	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()

	t.Run("scoped multi-type with propagation (clean type keys)", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scope(ctx, "hermes", ScopeReq{
			Actor: "user:u1",
			Scope: "app/code/debug",
			Types: []string{"domain", "app"},
		})
		if err != nil {
			t.Fatalf("Scope() err = %v", err)
		}
		if resp.Mode != ModeScoped {
			t.Fatalf("Mode = %q, want %q", resp.Mode, ModeScoped)
		}
		if !slices.Equal(resp.Targets["domain"], []string{"platform"}) {
			t.Fatalf("domain targets = %v, want [platform]", resp.Targets["domain"])
		}
		if !slices.Equal(resp.Targets["app"], []string{"atlas"}) {
			t.Fatalf("app targets = %v, want [atlas]", resp.Targets["app"])
		}
	})

	t.Run("all via service root", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scope(ctx, "hermes", ScopeReq{
			Actor: "user:root",
			Scope: "domain/delete",
			Types: []string{"domain"},
		})
		if err != nil {
			t.Fatalf("Scope() err = %v", err)
		}
		if resp.Mode != ModeAll {
			t.Fatalf("Mode = %q, want %q", resp.Mode, ModeAll)
		}
	})

	t.Run("all via type wildcard domain:*", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scope(ctx, "hermes", ScopeReq{
			Actor: "user:typeadmin",
			Scope: "domain/delete",
			Types: []string{"domain", "app"},
		})
		if err != nil {
			t.Fatalf("Scope() err = %v", err)
		}
		if resp.Mode != ModeAll {
			t.Fatalf("Mode = %q, want %q", resp.Mode, ModeAll)
		}
	})

	t.Run("none when blocked by app cap", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scope(ctx, "hermes", ScopeReq{
			Actor: "user:root",
			App:   "app:atlas",
			Scope: "domain/delete",
			Types: []string{"domain"},
		})
		if err != nil {
			t.Fatalf("Scope() err = %v", err)
		}
		if resp.Mode != ModeNone {
			t.Fatalf("Mode = %q, want %q", resp.Mode, ModeNone)
		}
	})
}

func TestScopesForFrontend(t *testing.T) {
	t.Parallel()

	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()

	t.Run("returns minimal granted scopes per target", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scopes(ctx, "hermes", ScopesReq{
			Actor:   "user:u1",
			Targets: []string{"domain:platform", "app:atlas", "app:other"},
		})
		if err != nil {
			t.Fatalf("Scopes() err = %v", err)
		}
		if !slices.Equal(resp.Scopes["domain:platform"], []string{"app/code", "domain/application/create"}) {
			t.Fatalf("domain:platform scopes = %v", resp.Scopes["domain:platform"])
		}
		if !slices.Equal(resp.Scopes["app:atlas"], []string{"app/code", "domain/application/create"}) {
			t.Fatalf("app:atlas scopes = %v", resp.Scopes["app:atlas"])
		}
		if len(resp.Scopes["app:other"]) != 0 {
			t.Fatalf("app:other scopes = %v, want empty", resp.Scopes["app:other"])
		}
	})

	t.Run("semantic intersection of root star with app capability ceiling", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scopes(ctx, "hermes", ScopesReq{
			Actor:   "user:root",
			App:     "app:atlas",
			Targets: []string{"domain:platform"},
		})
		if err != nil {
			t.Fatalf("Scopes() err = %v", err)
		}
		want := []string{"app/code", "domain/application", "team/member"}
		if !slices.Equal(resp.Scopes["domain:platform"], want) {
			t.Fatalf("root + atlas scopes = %v, want %v", resp.Scopes["domain:platform"], want)
		}
	})

	t.Run("root without app returns star", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Scopes(ctx, "hermes", ScopesReq{
			Actor:   "user:root",
			Targets: []string{"domain:any"},
		})
		if err != nil {
			t.Fatalf("Scopes() err = %v", err)
		}
		if !slices.Equal(resp.Scopes["domain:any"], []string{"*"}) {
			t.Fatalf("root scopes = %v, want [*]", resp.Scopes["domain:any"])
		}
	})
}

func TestExplainMultiplePathsAndDiagnostics(t *testing.T) {
	t.Parallel()

	now := time.Unix(2000, 0)
	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	users["user:expired"] = []Edge{
		{Entity: "user:expired", Relation: "@domain_admin", Target: "domain:platform", ExpiresAt: 1999},
	}
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader, WithNowFunc(func() time.Time { return now }))
	ctx := context.Background()

	t.Run("returns all independent paths for pruning", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Explain(ctx, "hermes", ExplainReq{
			Actor:  "user:dual",
			Scope:  "domain/application/create",
			Target: "domain:platform",
		})
		if err != nil {
			t.Fatalf("Explain() err = %v", err)
		}
		if !resp.Allowed || !resp.AppAllowed {
			t.Fatalf("Explain() allowed=%v appAllowed=%v, want true/true", resp.Allowed, resp.AppAllowed)
		}
		if len(resp.Paths) != 2 {
			t.Fatalf("Explain() returned %d paths, want 2: %+v", len(resp.Paths), resp.Paths)
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("json.Marshal(ExplainResp) err = %v", err)
		}
		if !strings.Contains(string(raw), `"kind":"link"`) || !strings.Contains(string(raw), `"entity":"user:dual"`) {
			t.Fatalf("ExplainResp JSON missing string kind or entity key: %s", raw)
		}
	})

	t.Run("reports expired edges on deny", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Explain(ctx, "hermes", ExplainReq{
			Actor:  "user:expired",
			Scope:  "domain/delete",
			Target: "domain:platform",
		})
		if err != nil {
			t.Fatalf("Explain() err = %v", err)
		}
		if resp.Allowed || resp.ExpiredEdges != 1 {
			t.Fatalf("Explain() allowed=%v expired=%d, want false/1", resp.Allowed, resp.ExpiredEdges)
		}
	})

	t.Run("reports app cap block while preserving actor paths", func(t *testing.T) {
		t.Parallel()
		resp, err := engine.Explain(ctx, "hermes", ExplainReq{
			Actor:  "user:root",
			App:    "app:atlas",
			Scope:  "domain/delete",
			Target: "domain:platform",
		})
		if err != nil {
			t.Fatalf("Explain() err = %v", err)
		}
		if resp.Allowed || resp.AppAllowed || len(resp.Paths) != 1 || resp.Paths[0].WildcardRoot != "service:hermes" {
			t.Fatalf("Explain() = %+v, want blocked by app with 1 service-root path", resp)
		}
	})
}

func TestSyncUserEvictWithoutSkeletonReloadAndRace(t *testing.T) {
	t.Parallel()

	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()

	ok, err := engine.Check(ctx, "hermes", CheckReq{
		Actor: "user:u1", Scope: "domain/application/create", Target: "domain:platform",
	})
	if err != nil || !ok {
		t.Fatalf("initial Check() = (%v, %v), want (true, nil)", ok, err)
	}
	if got := loader.loadCalls.Load(); got != 1 {
		t.Fatalf("loadCalls = %d, want 1", got)
	}

	// 撤销 user:u1 成员边：IsSkeleton = false 不应重建骨架 Graph
	loader.mu.Lock()
	loader.userEdges["hermes"]["user:u1"] = nil
	loader.changes["hermes"] = []Change{
		{Seq: 11, ServiceID: "hermes", Kind: ChangeEdge, Op: OpDelete, IsSkeleton: false, EntityKey: "user:u1"},
	}
	loader.mu.Unlock()

	if err := engine.Sync(ctx, "hermes"); err != nil {
		t.Fatalf("Sync() err = %v", err)
	}
	if got := loader.loadCalls.Load(); got != 1 {
		t.Fatalf("user-only Sync triggered skeleton reload: loadCalls = %d, want 1", got)
	}

	ok, err = engine.Check(ctx, "hermes", CheckReq{
		Actor: "user:u1", Scope: "domain/application/create", Target: "domain:platform",
	})
	if err != nil || ok {
		t.Fatalf("post-evict Check() = (%v, %v), want (false, nil)", ok, err)
	}

	// 并发读写与重载竞态验证
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				if id == 0 && i%10 == 0 {
					if err := engine.Reload(ctx, "hermes"); err != nil {
						t.Errorf("Reload() err = %v", err)
					}
					continue
				}
				if _, err := engine.Check(ctx, "hermes", CheckReq{
					Actor: "user:lead", Scope: "app/code/debug", Target: "app:atlas",
				}); err != nil {
					t.Errorf("Check() err = %v", err)
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkCheck(b *testing.B) {
	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	snap.UserEdges = users // 预热用户缓存（零回源场景）
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()
	req := CheckReq{
		Actor:  "user:u1",
		App:    "app:atlas",
		Scope:  "app/code/deploy",
		Target: "app:atlas",
	}
	if ok, err := engine.Check(ctx, "hermes", req); err != nil || !ok {
		b.Fatalf("warmup failed: ok=%v err=%v", ok, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ok, err := engine.Check(ctx, "hermes", req)
		if err != nil || !ok {
			b.Fatal("check failed")
		}
	}
}

func BenchmarkCheckParallel(b *testing.B) {
	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	snap.UserEdges = users
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()
	req := CheckReq{
		Actor:  "user:u1",
		App:    "app:atlas",
		Scope:  "app/code/deploy",
		Target: "app:atlas",
	}
	if ok, err := engine.Check(ctx, "hermes", req); err != nil || !ok {
		b.Fatalf("warmup failed: ok=%v err=%v", ok, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ok, err := engine.Check(ctx, "hermes", req)
			if err != nil || !ok {
				b.Fatal("check failed")
			}
		}
	})
}

func BenchmarkBatchCheck64(b *testing.B) {
	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	snap.UserEdges = users
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()

	items := make([]Item, 64)
	for i := range items {
		items[i] = Item{
			Scope:  fmt.Sprintf("app/code/op%d", i),
			Target: "app:atlas",
		}
	}
	req := BatchReq{
		Actor: "user:u1",
		App:   "app:atlas",
		Items: items,
	}
	if _, err := engine.BatchCheck(ctx, "hermes", req); err != nil {
		b.Fatalf("warmup failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := engine.BatchCheck(ctx, "hermes", req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScope(b *testing.B) {
	loader := newMemLoader()
	snap, users := sampleHermesFixture()
	snap.UserEdges = users
	loader.setService("hermes", snap, users)
	engine := NewEngine(loader)
	ctx := context.Background()
	req := ScopeReq{
		Actor: "user:u1",
		App:   "app:atlas",
		Scope: "app/code/debug",
		Types: []string{"domain", "app"},
	}
	if _, err := engine.Scope(ctx, "hermes", req); err != nil {
		b.Fatalf("warmup failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := engine.Scope(ctx, "hermes", req); err != nil {
			b.Fatal(err)
		}
	}
}
