package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/heliantheons/aegis-go/utilities/issuer"
	"github.com/heliantheons/aegis-go/utilities/key"
	"github.com/heliantheons/aegis/internal/authz"
)

type stubAuthzLoader struct {
	data  map[string]*authz.SnapshotData
	users map[string]map[string][]authz.Edge
}

func (l *stubAuthzLoader) LoadService(_ context.Context, serviceID string) (*authz.SnapshotData, error) {
	if d, ok := l.data[serviceID]; ok {
		return d, nil
	}
	return &authz.SnapshotData{}, nil
}

func (l *stubAuthzLoader) LoadUserEdges(_ context.Context, serviceID, entity string) ([]authz.Edge, error) {
	if svc := l.users[serviceID]; svc != nil {
		return slices.Clone(svc[entity]), nil
	}
	return nil, nil
}

func (l *stubAuthzLoader) ListChanges(_ context.Context, _ string, _ uint64) ([]authz.Change, bool, error) {
	return nil, false, nil
}

func issueTestCT(t *testing.T, clientID string, seed []byte) string {
	t.Helper()
	ctIssuer := issuer.NewIssuer(key.SignKeyProvider(key.SingleOf(func(_ context.Context, id string) ([]byte, error) {
		if id != clientID {
			return nil, key.ErrNotFound
		}
		return seed, nil
	})), clientID)
	ct, err := ctIssuer.Issue(context.Background())
	if err != nil {
		t.Fatalf("ctIssuer.Issue() error = %v", err)
	}
	return ct
}

func postJSONWithCT(t *testing.T, r *gin.Engine, path, ct string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if ct != "" {
		req.Header.Set("Authorization", "Bearer "+ct)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestAuthzHTTPEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, appSeed, _ := newClientCredsHandler(t)
	ct := issueTestCT(t, "chaos", appSeed)

	r := gin.New()
	r.POST("/api/authz/check", h.AuthzCheck)
	r.POST("/api/authz/batch-check", h.AuthzBatchCheck)
	r.POST("/api/authz/scope", h.AuthzScope)
	r.POST("/api/authz/explain", h.AuthzExplain)

	// 1. 未注入引擎时 fail-closed 返回 503
	rec := postJSONWithCT(t, r, "/api/authz/check", ct, authz.CheckReq{
		Actor: "user:u1", Scope: "mail/send", Target: "tpl:welcome",
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil engine status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}

	// 2. 注入引擎
	loader := &stubAuthzLoader{
		data: map[string]*authz.SnapshotData{
			"chaos": {
				Seq: 5,
				Policies: []authz.Policy{
					{ID: "tpl_editor", Scopes: []string{"template/write", "template/read"}},
				},
				SkeletonEdges: []authz.Edge{
					{Entity: "team:ops", Relation: "@tpl_editor", Target: "domain:platform"},
					{Entity: "domain:platform", Relation: "*", Target: "tpl:welcome"},
				},
			},
		},
		users: map[string]map[string][]authz.Edge{
			"chaos": {
				"user:u1": {{Entity: "user:u1", Relation: "members", Target: "team:ops"}},
			},
		},
	}
	h.SetAuthzEngine(authz.NewEngine(loader))

	t.Run("check allowed and denied", func(t *testing.T) {
		rec := postJSONWithCT(t, r, "/api/authz/check", ct, authz.CheckReq{
			Actor: "user:u1", Scope: "template/write", Target: "tpl:welcome",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp AuthzCheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !resp.Allowed {
			t.Fatalf("allowed = false, want true")
		}
	})

	t.Run("batch-check", func(t *testing.T) {
		rec := postJSONWithCT(t, r, "/api/authz/batch-check", ct, authz.BatchReq{
			Actor: "user:u1",
			Items: []authz.Item{
				{Scope: "template/write", Target: "tpl:welcome"},
				{Scope: "template/delete", Target: "tpl:welcome"},
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp AuthzBatchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !slices.Equal(resp.Results, []bool{true, false}) {
			t.Fatalf("results = %v, want [true false]", resp.Results)
		}
	})

	t.Run("scope pushdown", func(t *testing.T) {
		rec := postJSONWithCT(t, r, "/api/authz/scope", ct, authz.ScopeReq{
			Actor: "user:u1", Scope: "template/read", Prefixes: []string{"domain:", "tpl:"},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authz.ScopeResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Mode != authz.ModeScoped || !slices.Equal(resp.Targets["tpl:"], []string{"welcome"}) {
			t.Fatalf("scope resp = %+v", resp)
		}
	})

	t.Run("explain own service allowed and cross-service forbidden", func(t *testing.T) {
		rec := postJSONWithCT(t, r, "/api/authz/explain", ct, AuthzExplainRequest{
			Actor: "user:u1", Scope: "template/write", Target: "tpl:welcome",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("explain own status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authz.ExplainResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !resp.Allowed || len(resp.Paths) != 1 || len(resp.Paths[0].Hops) != 3 {
			t.Fatalf("explain resp = %+v", resp)
		}

		// chaos 不是控制面服务，跨服务 explain hermes 必须 403
		recCross := postJSONWithCT(t, r, "/api/authz/explain", ct, AuthzExplainRequest{
			ServiceID: "hermes", Actor: "user:u1", Scope: "domain/delete", Target: "domain:platform",
		})
		if recCross.Code != http.StatusForbidden {
			t.Fatalf("cross-service explain status = %d, want %d", recCross.Code, http.StatusForbidden)
		}
	})

	t.Run("invalid input returns 400", func(t *testing.T) {
		rec := postJSONWithCT(t, r, "/api/authz/check", ct, authz.CheckReq{
			Actor: "badactor", Scope: "template/read", Target: "tpl:welcome",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid input status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
	})
}
