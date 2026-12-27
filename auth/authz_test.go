package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/heliantheons/aegis-go/utilities/issuer"
	"github.com/heliantheons/aegis-go/utilities/key"
	"github.com/heliantheons/aegis/internal/authz"
	"github.com/heliantheons/aegis/models"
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

func postJSONWithBearer(t *testing.T, r *gin.Engine, path, tokenStr string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if tokenStr != "" {
		req.Header.Set("Authorization", "Bearer "+tokenStr)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestAuthzHTTPEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, _, _ := newClientCredsHandler(t)
	svcSeed := bytes.Repeat([]byte{0x33}, 48)
	ct := issueTestCT(t, "chaos", svcSeed)

	r := gin.New()
	r.POST("/api/authz/check", h.AuthzCheck)
	r.POST("/api/authz/batch-check", h.AuthzBatchCheck)
	r.POST("/api/authz/scope", h.AuthzScope)
	r.POST("/api/authz/explain", h.AuthzExplain)
	r.POST("/api/authz/self/check", h.AuthzSelfCheck)
	r.POST("/api/authz/self/batch-check", h.AuthzSelfBatchCheck)
	r.POST("/api/authz/self/scopes", h.AuthzSelfScopes)

	// 1. 未注入引擎时 fail-closed 返回 503，错误体符合 error + error_description 规范
	rec := postJSONWithBearer(t, r, "/api/authz/check", ct, authz.CheckReq{
		Actor: "user:u1", Scope: "mail/send", Target: "tpl:welcome",
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil engine status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(rec.Body.String(), `"error_description"`) {
		t.Fatalf("expected standard autherror body, got: %s", rec.Body.String())
	}

	// 2. 注入引擎（含 chaos 服务与 keryx 服务供 UAT 自查）
	loader := &stubAuthzLoader{
		data: map[string]*authz.SnapshotData{
			"chaos": {
				Policies: []authz.Policy{
					{ID: "tpl_editor", Scopes: []string{"template/write", "template/read"}},
				},
				SkeletonEdges: []authz.Edge{
					{Entity: "team:ops", Relation: "@tpl_editor", Target: "domain:platform"},
					{Entity: "domain:platform", Relation: "*", Target: "tpl:welcome"},
				},
			},
			"keryx": {
				Policies: []authz.Policy{
					{ID: "event_writer", Scopes: []string{"event/publish", "event/read"}},
				},
				SkeletonEdges: []authz.Edge{
					{Entity: "domain:platform", Relation: "*", Target: "topic:authz"},
				},
			},
		},
		users: map[string]map[string][]authz.Edge{
			"chaos": {
				"user:u1": {{Entity: "user:u1", Relation: "members", Target: "team:ops"}},
			},
			"keryx": {
				"user:u1": {{Entity: "user:u1", Relation: "@event_writer", Target: "domain:platform"}},
			},
		},
	}
	h.SetAuthzEngine(authz.NewEngine(loader))

	t.Run("check returns 200 on allow and 403 on deny with empty body", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/authz/check", ct, authz.CheckReq{
			Actor: "user:u1", Scope: "template/write", Target: "tpl:welcome",
		})
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Fatalf("allow = (%d, %q), want (200, empty)", rec.Code, rec.Body.String())
		}

		recDeny := postJSONWithBearer(t, r, "/api/authz/check", ct, authz.CheckReq{
			Actor: "user:u1", Scope: "template/delete", Target: "tpl:welcome",
		})
		if recDeny.Code != http.StatusForbidden || recDeny.Body.Len() != 0 {
			t.Fatalf("deny = (%d, %q), want (403, empty)", recDeny.Code, recDeny.Body.String())
		}
	})

	t.Run("batch-check returns flat target->scope->bool map", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/authz/batch-check", ct, authz.BatchReq{
			Actor: "user:u1",
			Items: []authz.Item{
				{Scope: "template/write", Target: "tpl:welcome"},
				{Scope: "template/delete", Target: "tpl:welcome"},
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var results map[string]map[string]bool
		if err := json.Unmarshal(rec.Body.Bytes(), &results); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !results["tpl:welcome"]["template/write"] || results["tpl:welcome"]["template/delete"] {
			t.Fatalf("results = %+v, want write=true delete=false", results)
		}
	})

	t.Run("scope pushdown uses clean type keys without colon", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/authz/scope", ct, authz.ScopeReq{
			Actor: "user:u1", Scope: "template/read", Types: []string{"domain", "tpl"},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authz.ScopeResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Mode != authz.ModeScoped || !slices.Equal(resp.Targets["tpl"], []string{"welcome"}) {
			t.Fatalf("scope resp = %+v", resp)
		}
	})

	t.Run("explain returns flat [][]Edge paths and blocks cross-service", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/authz/explain", ct, AuthzExplainRequest{
			Actor: "user:u1", Scope: "template/write", Target: "tpl:welcome",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("explain own status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var paths [][]authz.Edge
		if err := json.Unmarshal(rec.Body.Bytes(), &paths); err != nil {
			t.Fatalf("unmarshal explain paths: %v (body=%s)", err, rec.Body.String())
		}
		if len(paths) != 1 || len(paths[0]) != 3 || paths[0][0].Entity != "user:u1" || paths[0][1].Relation != "@tpl_editor" {
			t.Fatalf("explain paths = %+v", paths)
		}

		recNone := postJSONWithBearer(t, r, "/api/authz/explain", ct, AuthzExplainRequest{
			Actor: "user:u1", Scope: "template/delete", Target: "tpl:welcome",
		})
		if recNone.Code != http.StatusOK || strings.TrimSpace(recNone.Body.String()) != "[]" {
			t.Fatalf("explain unreachable = (%d, %q), want (200, [])", recNone.Code, recNone.Body.String())
		}

		recCross := postJSONWithBearer(t, r, "/api/authz/explain", ct, AuthzExplainRequest{
			ServiceID: "hermes", Actor: "user:u1", Scope: "domain/delete", Target: "domain:platform",
		})
		if recCross.Code != http.StatusForbidden {
			t.Fatalf("cross-service explain status = %d, want %d", recCross.Code, http.StatusForbidden)
		}
	})

	t.Run("frontend UAT self check, batch-check, and scopes", func(t *testing.T) {
		uat, _, err := h.tokenSvc.IssueUserAccessToken(
			context.Background(),
			&models.Application{DomainID: "platform", AppID: "chaos"},
			&models.Service{DomainID: "platform", ServiceID: "keryx", AccessTokenExpiresIn: 300},
			&models.UserWithDecrypted{User: models.User{OpenID: "u1"}},
			"openid",
		)
		if err != nil {
			t.Fatalf("IssueUserAccessToken() error = %v", err)
		}

		// self/check: 有权限 200 空体，无权限 403 空体
		recAllow := postJSONWithBearer(t, r, "/api/authz/self/check", uat, SelfCheckRequest{
			Scope: "event/publish", Target: "topic:authz",
		})
		if recAllow.Code != http.StatusOK || recAllow.Body.Len() != 0 {
			t.Fatalf("self/check allow = (%d, %q), want (200, empty)", recAllow.Code, recAllow.Body.String())
		}
		recDeny := postJSONWithBearer(t, r, "/api/authz/self/check", uat, SelfCheckRequest{
			Scope: "event/delete", Target: "topic:authz",
		})
		if recDeny.Code != http.StatusForbidden || recDeny.Body.Len() != 0 {
			t.Fatalf("self/check deny = (%d, %q), want (403, empty)", recDeny.Code, recDeny.Body.String())
		}

		// self/batch-check
		recBatch := postJSONWithBearer(t, r, "/api/authz/self/batch-check", uat, SelfBatchRequest{
			Items: []authz.Item{
				{Scope: "event/publish", Target: "topic:authz"},
				{Scope: "event/delete", Target: "topic:authz"},
			},
		})
		if recBatch.Code != http.StatusOK {
			t.Fatalf("self/batch-check status = %d body = %s", recBatch.Code, recBatch.Body.String())
		}
		var batchResults map[string]map[string]bool
		if err := json.Unmarshal(recBatch.Body.Bytes(), &batchResults); err != nil {
			t.Fatalf("unmarshal batch: %v", err)
		}
		if !batchResults["topic:authz"]["event/publish"] || batchResults["topic:authz"]["event/delete"] {
			t.Fatalf("self/batch-check results = %+v", batchResults)
		}

		// self/scopes: 直接返回 map[target][]scope
		recScopes := postJSONWithBearer(t, r, "/api/authz/self/scopes", uat, SelfScopesRequest{
			Targets: []string{"topic:authz"},
		})
		if recScopes.Code != http.StatusOK {
			t.Fatalf("self/scopes status = %d body = %s", recScopes.Code, recScopes.Body.String())
		}
		var scopes map[string][]string
		if err := json.Unmarshal(recScopes.Body.Bytes(), &scopes); err != nil {
			t.Fatalf("unmarshal scopes: %v", err)
		}
		if !slices.Equal(scopes["topic:authz"], []string{"event/publish", "event/read"}) {
			t.Fatalf("self/scopes = %+v", scopes)
		}

		// 传 CT 调 self 端点必须 401 拒绝（仅接受 UAT）
		recWrongToken := postJSONWithBearer(t, r, "/api/authz/self/scopes", ct, SelfScopesRequest{
			Targets: []string{"topic:authz"},
		})
		if recWrongToken.Code != http.StatusUnauthorized {
			t.Fatalf("CT on self endpoint status = %d, want %d", recWrongToken.Code, http.StatusUnauthorized)
		}
	})

	t.Run("invalid input returns 400", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/authz/check", ct, authz.CheckReq{
			Actor: "badactor", Scope: "template/read", Target: "tpl:welcome",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid input status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
	})
}

func TestCheckEndpointWithServiceCT(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, appSeed, _ := newClientCredsHandler(t)
	svcSeed := bytes.Repeat([]byte{0x33}, 48)
	svcCT := issueTestCT(t, "chaos", svcSeed)
	appCT := issueTestCT(t, "chaos", appSeed)

	r := gin.New()
	r.POST("/api/check", h.Check)

	t.Run("singular relation allowed via service CT", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/check", svcCT, map[string]any{
			"subject_type": "user",
			"subject_id":   "u-admin",
			"relation":     "admin",
			"object_type":  "service",
			"object_id":    "chaos",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp CheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !resp.Allowed || !resp.Results["admin"] {
			t.Fatalf("resp = %+v, want allowed=true and results[admin]=true", resp)
		}
	})

	t.Run("singular relation denied for non-admin user", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/check", svcCT, map[string]any{
			"subject_type": "user",
			"subject_id":   "u-guest",
			"relation":     "admin",
			"object_type":  "service",
			"object_id":    "chaos",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp CheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Allowed || resp.Results["admin"] {
			t.Fatalf("resp = %+v, want allowed=false", resp)
		}
	})

	t.Run("plural relations remains backward compatible", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/check", svcCT, map[string]any{
			"subject_type": "user",
			"subject_id":   "u-admin",
			"relations":    []string{"admin", "editor"},
			"object_type":  "service",
			"object_id":    "chaos",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp CheckResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !resp.Results["admin"] || resp.Results["editor"] {
			t.Fatalf("results = %+v, want admin=true editor=false", resp.Results)
		}
	})

	t.Run("rejects application CT on service check endpoint", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/check", appCT, map[string]any{
			"subject_type": "user",
			"subject_id":   "u-admin",
			"relation":     "admin",
			"object_type":  "service",
			"object_id":    "chaos",
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
		}
	})

	t.Run("rejects request missing both relation and relations", func(t *testing.T) {
		rec := postJSONWithBearer(t, r, "/api/check", svcCT, map[string]any{
			"subject_type": "user",
			"subject_id":   "u-admin",
			"object_type":  "service",
			"object_id":    "chaos",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
	})
}
