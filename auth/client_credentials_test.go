package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	aegisservice "github.com/heliantheons/aegis-go/service"
	"github.com/heliantheons/aegis-go/utilities/issuer"
	"github.com/heliantheons/aegis-go/utilities/key"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/internal/authorize"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/provision"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/internal/token"
	"github.com/heliantheons/aegis/rpc/hermes"
)

type clientCredsHermesConn struct {
	grpc.ClientConnInterface
	domainSeed []byte
	appSeed    []byte
	svcSeed    []byte
}

func (s *clientCredsHermesConn) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	switch {
	case strings.HasSuffix(method, "/GetDomain"):
		req, ok := args.(*hermesv1.GetDomainRequest)
		if !ok {
			return fmt.Errorf("unexpected args %T", args)
		}
		dom, ok := reply.(*hermesv1.Domain)
		if !ok {
			return fmt.Errorf("unexpected reply %T", reply)
		}
		dom.DomainId = req.DomainId
		return nil
	case strings.HasSuffix(method, "/GetApplication"):
		req, ok := args.(*hermesv1.GetApplicationRequest)
		if !ok {
			return fmt.Errorf("unexpected args %T", args)
		}
		app, ok := reply.(*hermesv1.Application)
		if !ok {
			return fmt.Errorf("unexpected reply %T", reply)
		}
		app.AppId = req.AppId
		app.DomainId = "platform"
		return nil
	case strings.HasSuffix(method, "/GetService"):
		req, ok := args.(*hermesv1.GetServiceRequest)
		if !ok {
			return fmt.Errorf("unexpected args %T", args)
		}
		svc, ok := reply.(*hermesv1.Service)
		if !ok {
			return fmt.Errorf("unexpected reply %T", reply)
		}
		if req.ServiceId != "keryx" && req.ServiceId != "chaos" {
			return status.Errorf(codes.NotFound, "unknown service %q", req.ServiceId)
		}
		svc.ServiceId = req.ServiceId
		svc.DomainId = "platform"
		svc.AccessTokenExpiresIn = 3600
		return nil
	case strings.HasSuffix(method, "/GetApplicationServiceRelations"):
		req, ok := args.(*hermesv1.GetApplicationServiceRelationsRequest)
		if !ok {
			return fmt.Errorf("unexpected args %T", args)
		}
		relResp, ok := reply.(*hermesv1.ApplicationServiceRelationList)
		if !ok {
			return fmt.Errorf("unexpected reply %T", reply)
		}
		if req.AppId == "chaos" {
			relResp.Relations = []*hermesv1.ApplicationServiceRelation{
				{AppId: "chaos", ServiceId: "keryx", Relation: "*"},
				{AppId: "chaos", ServiceId: "chaos", Relation: "*"},
			}
		}
		return nil
	case strings.HasSuffix(method, "/GetKeys"):
		req, ok := args.(*hermesv1.GetKeysRequest)
		if !ok {
			return fmt.Errorf("unexpected args %T", args)
		}
		keys, ok := reply.(*hermesv1.KeySet)
		if !ok {
			return fmt.Errorf("unexpected reply %T", reply)
		}
		switch req.OwnerType {
		case "domain":
			keys.Keys = [][]byte{s.domainSeed}
		case "application":
			if req.OwnerId == "chaos" {
				keys.Keys = [][]byte{s.appSeed}
			}
		case "service":
			keys.Keys = [][]byte{s.svcSeed}
		}
		return nil
	case strings.HasSuffix(method, "/FindRelationships"):
		req, ok := args.(*hermesv1.FindRelationshipsRequest)
		if !ok {
			return fmt.Errorf("unexpected args %T", args)
		}
		relResp, ok := reply.(*hermesv1.Relationships)
		if !ok {
			return fmt.Errorf("unexpected reply %T", reply)
		}
		if req.ServiceId == "chaos" && req.SubjectType == "user" && req.SubjectId == "u-admin" {
			relResp.Items = []*hermesv1.Relationship{
				{
					ServiceId:   "chaos",
					SubjectType: "user",
					SubjectId:   "u-admin",
					Relation:    "admin",
					ObjectType:  "*",
					ObjectId:    "*",
				},
			}
		}
		return nil
	default:
		return fmt.Errorf("unexpected RPC %s", method)
	}
}

func newClientCredsHandler(t *testing.T) (*Handler, []byte, []byte) {
	t.Helper()
	originTestConfig(t)

	domainSeed := bytes.Repeat([]byte{0x11}, 48)
	appSeed := bytes.Repeat([]byte{0x22}, 48)
	svcSeed := bytes.Repeat([]byte{0x33}, 48)

	conn := &clientCredsHermesConn{
		domainSeed: domainSeed,
		appSeed:    appSeed,
		svcSeed:    svcSeed,
	}
	redis := &originRedis{values: make(map[string]string)}
	hermesClient := hermes.New(conn)
	cm := cache.NewManager(hermesClient, redis)
	t.Cleanup(cm.Close)

	domainSign := key.MultiOf(func(ctx context.Context, clientID string) ([][]byte, error) {
		app, err := cm.GetApplication(ctx, clientID)
		if err != nil {
			return nil, err
		}
		dom, err := cm.GetDomain(ctx, app.DomainID)
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(dom.Keys.Keys))
		for i, k := range dom.Keys.Keys {
			out[i] = k.PrivateKey
		}
		return out, nil
	})
	domainVerify := key.MultiOf(func(ctx context.Context, clientID string) ([][]byte, error) {
		app, err := cm.GetApplication(ctx, clientID)
		if err != nil {
			return nil, err
		}
		dom, err := cm.GetDomain(ctx, app.DomainID)
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(dom.Keys.Keys))
		for i, k := range dom.Keys.Keys {
			out[i] = k.PublicKey
		}
		return out, nil
	})
	svcKey := key.MultiOf(func(ctx context.Context, audience string) ([][]byte, error) {
		svc, err := cm.GetService(ctx, audience)
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(svc.Keys.Keys))
		for i, k := range svc.Keys.Keys {
			out[i] = k.SecretKey
		}
		return out, nil
	})
	appVerify := key.MultiOf(func(ctx context.Context, clientID string) ([][]byte, error) {
		app, err := cm.GetApplication(ctx, clientID)
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(app.Keys.Keys))
		for i, k := range app.Keys.Keys {
			out[i] = k.PublicKey
		}
		return out, nil
	})
	svcVerify := key.MultiOf(func(ctx context.Context, serviceID string) ([][]byte, error) {
		svc, err := cm.GetService(ctx, serviceID)
		if err != nil {
			return nil, err
		}
		out := make([][]byte, len(svc.Keys.Keys))
		for i, k := range svc.Keys.Keys {
			out[i] = k.PublicKey
		}
		return out, nil
	})

	tokenSvc := token.NewService(cm, domainSign, domainVerify, svcKey, appVerify, nil)
	tokenSvc.SetServiceVerifyProvider(svcVerify)
	authSvc := authorize.NewService(cm, hermesClient, nil, tokenSvc, time.Minute)
	h := &Handler{
		provisionSvc: provision.NewService(cm),
		authorizeSvc: authSvc,
		tokenSvc:     tokenSvc,
	}

	dom, err := cm.GetDomain(context.Background(), "platform")
	if err != nil {
		t.Fatalf("GetDomain() error = %v", err)
	}
	return h, appSeed, dom.Keys.Main.PublicKey
}

func TestClientCredentialsSATIssuance(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, appSeed, domainPubKey := newClientCredsHandler(t)

	r := gin.New()
	r.POST("/api/token", h.Token)

	ctIssuer := issuer.NewIssuer(key.SignKeyProvider(key.SingleOf(func(_ context.Context, id string) ([]byte, error) {
		if id != "chaos" {
			return nil, key.ErrNotFound
		}
		return appSeed, nil
	})), "chaos")
	ct, err := ctIssuer.Issue(context.Background())
	if err != nil {
		t.Fatalf("ctIssuer.Issue() error = %v", err)
	}

	decryptor := aegisservice.NewDecryptor("keryx", nil, key.SingleOf(func(_ context.Context, id string) ([]byte, error) {
		if id != "chaos" {
			return nil, key.ErrNotFound
		}
		return domainPubKey, nil
	}))

	t.Run("json single audience returns valid SAT", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","audience":"keryx","scope":"events:publish"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+ct)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
		}
		var resp authorize.TokenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp.TokenType != "Bearer" || resp.ExpiresIn != 3600 || resp.Scope != "events:publish" {
			t.Fatalf("unexpected token response: %#v", resp)
		}
		parsed, err := decryptor.Interpret(context.Background(), resp.AccessToken)
		if err != nil {
			t.Fatalf("Decryptor.Interpret() error = %v", err)
		}
		sat, ok := parsed.(*tokendef.ServiceAccessToken)
		if !ok || sat.Type() != tokendef.TokenTypeSAT {
			t.Fatalf("parsed token = %T, want *ServiceAccessToken", parsed)
		}
		if sat.ClientID() != "chaos" || sat.Audience() != "keryx" {
			t.Fatalf("unexpected SAT claims: client_id=%q audience=%q", sat.ClientID(), sat.Audience())
		}
		if _, ok := sat.Scopes()["events:publish"]; !ok {
			t.Fatalf("SAT missing events:publish scope: %v", sat.Scopes())
		}
	})

	t.Run("json multi audience returns keyed SAT map", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","audiences":{"keryx":{"scope":"events:publish"}}}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+ct)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
		}
		var resp authorize.MultiAudienceTokenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal multi response: %v", err)
		}
		if resp["keryx"] == nil || resp["keryx"].AccessToken == "" {
			t.Fatalf("expected keryx token in response: %#v", resp)
		}
	})

	t.Run("form single audience returns SAT", func(t *testing.T) {
		form := url.Values{
			"grant_type": {"client_credentials"},
			"audience":   {"keryx"},
			"scope":      {"events:publish"},
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+ct)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("rejects unauthorized target service", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","audience":"hermes","scope":"events:publish"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+ct)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403, body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("rejects unauthenticated public client", func(t *testing.T) {
		body := `{"grant_type":"client_credentials","client_id":"public-app","audience":"keryx"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401, body=%s", rec.Code, rec.Body.String())
		}
	})
}
