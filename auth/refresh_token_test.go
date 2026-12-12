package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/heliantheons/aegis-go/utilities/key"
	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/authorize"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/provision"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/internal/token"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/aegis/rpc/hermes"
)

type refreshHermesConn struct {
	grpc.ClientConnInterface
	domainSeed      []byte
	svcSeed         []byte
	userStatus      int32
	allowedServices []string
}

func (s *refreshHermesConn) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	switch {
	case strings.HasSuffix(method, "/GetDomain"):
		req, ok := args.(*hermesv1.GetDomainRequest)
		if !ok {
			return fmt.Errorf("unexpected GetDomain args %T", args)
		}
		dom, ok := reply.(*hermesv1.Domain)
		if !ok {
			return fmt.Errorf("unexpected GetDomain reply %T", reply)
		}
		dom.DomainId = req.DomainId
		return nil
	case strings.HasSuffix(method, "/GetApplication"):
		req, ok := args.(*hermesv1.GetApplicationRequest)
		if !ok {
			return fmt.Errorf("unexpected GetApplication args %T", args)
		}
		app, ok := reply.(*hermesv1.Application)
		if !ok {
			return fmt.Errorf("unexpected GetApplication reply %T", reply)
		}
		if req.AppId != "atlas" {
			return status.Errorf(codes.NotFound, "unknown application %q", req.AppId)
		}
		app.AppId = "atlas"
		app.DomainId = "platform"
		app.IdTokenExpiresIn = 86400
		app.RefreshTokenExpiresIn = 604800
		return nil
	case strings.HasSuffix(method, "/GetService"):
		req, ok := args.(*hermesv1.GetServiceRequest)
		if !ok {
			return fmt.Errorf("unexpected GetService args %T", args)
		}
		svc, ok := reply.(*hermesv1.Service)
		if !ok {
			return fmt.Errorf("unexpected GetService reply %T", reply)
		}
		if req.ServiceId != "hermes" {
			return status.Errorf(codes.NotFound, "unknown service %q", req.ServiceId)
		}
		svc.ServiceId = "hermes"
		svc.DomainId = "platform"
		svc.AccessTokenExpiresIn = 300
		return nil
	case strings.HasSuffix(method, "/GetDecryptedUser"):
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return fmt.Errorf("unexpected GetDecryptedUser args %T", args)
		}
		resp, ok := reply.(*hermesv1.DecryptedUser)
		if !ok {
			return fmt.Errorf("unexpected GetDecryptedUser reply %T", reply)
		}
		nickname := "Helian"
		picture := "https://asset.example/avatar.png"
		email := "staff@example.com"
		phone := "+8613800138000"
		resp.User = &hermesv1.User{
			Openid:   req.Openid,
			Status:   s.userStatus,
			Nickname: &nickname,
			Picture:  &picture,
			Email:    &email,
		}
		resp.Phone = phone
		return nil
	case strings.HasSuffix(method, "/GetKeys"):
		req, ok := args.(*hermesv1.GetKeysRequest)
		if !ok {
			return fmt.Errorf("unexpected GetKeys args %T", args)
		}
		ks, ok := reply.(*hermesv1.KeySet)
		if !ok {
			return fmt.Errorf("unexpected GetKeys reply %T", reply)
		}
		switch req.OwnerType {
		case "domain":
			ks.Keys = [][]byte{s.domainSeed}
		case "service":
			ks.Keys = [][]byte{s.svcSeed}
		}
		return nil
	case strings.HasSuffix(method, "/GetApplicationServiceRelations"):
		req, ok := args.(*hermesv1.GetApplicationServiceRelationsRequest)
		if !ok {
			return fmt.Errorf("unexpected GetApplicationServiceRelations args %T", args)
		}
		relResp, ok := reply.(*hermesv1.ApplicationServiceRelationList)
		if !ok {
			return fmt.Errorf("unexpected GetApplicationServiceRelations reply %T", reply)
		}
		for _, svcID := range s.allowedServices {
			relResp.Relations = append(relResp.Relations, &hermesv1.ApplicationServiceRelation{
				AppId:     req.AppId,
				ServiceId: svcID,
				Relation:  "*",
			})
		}
		return nil
	default:
		return fmt.Errorf("unexpected RPC %s", method)
	}
}

type refreshRedis struct {
	originRedis
}

func (s *refreshRedis) SAdd(_ context.Context, _ string, _ ...any) error {
	s.writes++
	return nil
}

func refreshFixture(t *testing.T, userStatus int32, allowedServices ...string) (*Handler, *refreshRedis, *rsa.PrivateKey) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal PKCS8 key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	prevKey := config.Cfg().GetString("oidc.signing-key")
	prevEndpoint := config.Cfg().GetString("aegis.endpoint")
	config.Cfg().Set("oidc.signing-key", keyPEM)
	config.Cfg().Set("aegis.endpoint", "https://aegis.example")
	t.Cleanup(func() {
		config.Cfg().Set("oidc.signing-key", prevKey)
		config.Cfg().Set("aegis.endpoint", prevEndpoint)
	})

	domainSeed := bytes.Repeat([]byte{0x11}, 48)
	svcSeed := bytes.Repeat([]byte{0x22}, 48)
	redis := &refreshRedis{originRedis: originRedis{values: make(map[string]string)}}
	conn := &refreshHermesConn{
		domainSeed:      domainSeed,
		svcSeed:         svcSeed,
		userStatus:      userStatus,
		allowedServices: allowedServices,
	}
	client := hermes.New(conn)
	cm := cache.NewManager(client, redis)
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
	tokenSvc := token.NewService(cm, domainSign, domainVerify, svcKey, nil)
	userSvc := user.NewService(cm, client)
	provisionSvc := provision.NewService(cm)
	authorizeSvc := authorize.NewService(cm, client, userSvc, tokenSvc, nil, time.Minute)
	return &Handler{
		provisionSvc: provisionSvc,
		authorizeSvc: authorizeSvc,
		tokenSvc:     tokenSvc,
		userSvc:      userSvc,
	}, redis, privateKey
}

func seedRefreshToken(t *testing.T, redis *refreshRedis, rt *cache.RefreshToken) {
	t.Helper()
	encoded, err := json.Marshal(rt)
	if err != nil {
		t.Fatalf("marshal refresh token: %v", err)
	}
	redis.values[config.GetCacheKeyPrefix("refresh_token")+rt.Token] = string(encoded)
}

func postRefreshToken(handler *Handler, form url.Values) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/api/token",
		strings.NewReader(form.Encode()),
	)
	c.Request.Header.Set("Content-Type", gin.MIMEPOSTForm)
	handler.Token(c)
	return recorder
}

func TestRefreshTokenReissuesIDTokenByScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, redis, privateKey := refreshFixture(t, 0, "hermes")

	seedRefreshToken(t, redis, &cache.RefreshToken{
		Token:     "rt-with-openid",
		OpenID:    "open-123",
		ClientID:  "atlas",
		Audience:  "hermes",
		Scope:     "openid profile email offline_access",
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	})
	seedRefreshToken(t, redis, &cache.RefreshToken{
		Token:     "rt-no-openid",
		OpenID:    "open-123",
		ClientID:  "atlas",
		Audience:  "hermes",
		Scope:     "offline_access",
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	})

	t.Run("reissues id_token when refresh token scope contains openid", func(t *testing.T) {
		rec := postRefreshToken(handler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"rt-with-openid"},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authorize.TokenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.AccessToken == "" || resp.ExpiresIn != 300 {
			t.Fatalf("unexpected access token response: expires_in=%d empty=%v", resp.ExpiresIn, resp.AccessToken == "")
		}
		if resp.IDToken == "" {
			t.Fatal("expected refreshed id_token when openid scope was granted")
		}
		var claims token.IDTokenClaims
		parsed, err := jwt.ParseWithClaims(resp.IDToken, &claims, func(_ *jwt.Token) (any, error) {
			return &privateKey.PublicKey, nil
		})
		if err != nil || !parsed.Valid {
			t.Fatalf("verify refreshed id_token: err=%v valid=%v", err, parsed != nil && parsed.Valid)
		}
		if claims.Subject != "open-123" || claims.Issuer != "https://aegis.example/api" {
			t.Fatalf("unexpected id_token subject/issuer: %+v", claims)
		}
		if claims.Nonce != "" {
			t.Fatalf("refreshed id_token should not fabricate nonce, got %q", claims.Nonce)
		}
		if claims.Nickname != "Helian" || claims.Email != "staff@example.com" || claims.PhoneNumber != "" {
			t.Fatalf("unexpected id_token profile claims: %+v", claims)
		}
		if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl != 24*time.Hour {
			t.Fatalf("id_token ttl = %v, want %v", ttl, 24*time.Hour)
		}
	})

	t.Run("omits id_token when refresh token scope does not include openid", func(t *testing.T) {
		rec := postRefreshToken(handler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"rt-no-openid"},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authorize.TokenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.IDToken != "" {
			t.Fatalf("unexpected id_token without openid scope: %q", resp.IDToken)
		}
	})

	t.Run("narrows scope and rejects scope escalation", func(t *testing.T) {
		narrow := postRefreshToken(handler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"rt-with-openid"},
			"scope":         {"openid"},
		})
		if narrow.Code != http.StatusOK {
			t.Fatalf("narrow status = %d, body = %s", narrow.Code, narrow.Body.String())
		}
		var resp authorize.TokenResponse
		if err := json.Unmarshal(narrow.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		var claims token.IDTokenClaims
		if _, err := jwt.ParseWithClaims(resp.IDToken, &claims, func(_ *jwt.Token) (any, error) {
			return &privateKey.PublicKey, nil
		}); err != nil {
			t.Fatalf("parse narrowed id_token: %v", err)
		}
		if claims.Nickname != "" || claims.Email != "" {
			t.Fatalf("narrowed id_token leaked unrequested claims: %+v", claims)
		}

		escalate := postRefreshToken(handler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"rt-with-openid"},
			"scope":         {"openid phone"},
		})
		if escalate.Code != http.StatusBadRequest {
			t.Fatalf("escalate status = %d, want 400, body = %s", escalate.Code, escalate.Body.String())
		}
		if !strings.Contains(escalate.Body.String(), `"invalid_scope"`) {
			t.Fatalf("escalate body = %s, want invalid_scope", escalate.Body.String())
		}
	})

	t.Run("rejects expired or missing refresh token with 400 invalid_grant", func(t *testing.T) {
		rec := postRefreshToken(handler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"missing-token"},
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_grant"`) {
			t.Fatalf("status = %d body = %s, want 400 invalid_grant", rec.Code, rec.Body.String())
		}
	})

	t.Run("rejects disabled user on refresh with 400 invalid_grant", func(t *testing.T) {
		disabledHandler, disabledRedis, _ := refreshFixture(t, 1, "hermes")
		seedRefreshToken(t, disabledRedis, &cache.RefreshToken{
			Token:     "rt-disabled",
			OpenID:    "open-123",
			ClientID:  "atlas",
			Audience:  "hermes",
			Scope:     "openid offline_access",
			ExpiresAt: time.Now().Add(time.Hour),
			CreatedAt: time.Now(),
		})
		rec := postRefreshToken(disabledHandler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"rt-disabled"},
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_grant"`) {
			t.Fatalf("disabled user status = %d body = %s, want 400 invalid_grant", rec.Code, rec.Body.String())
		}
	})

	t.Run("rejects revoked application-service grant on refresh with 400 invalid_grant", func(t *testing.T) {
		revokedHandler, revokedRedis, _ := refreshFixture(t, 0)
		seedRefreshToken(t, revokedRedis, &cache.RefreshToken{
			Token:     "rt-revoked-grant",
			OpenID:    "open-123",
			ClientID:  "atlas",
			Audience:  "hermes",
			Scope:     "openid offline_access",
			ExpiresAt: time.Now().Add(time.Hour),
			CreatedAt: time.Now(),
		})
		rec := postRefreshToken(revokedHandler, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"atlas"},
			"refresh_token": {"rt-revoked-grant"},
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_grant"`) {
			t.Fatalf("revoked grant status = %d body = %s, want 400 invalid_grant", rec.Code, rec.Body.String())
		}
	})
}

func TestOIDCMetadataAndJWKSExposePublicCacheHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _, _ := refreshFixture(t, 0, "hermes")

	for _, tc := range []struct {
		name string
		call func(*gin.Context)
	}{
		{name: "discovery", call: handler.Discovery},
		{name: "jwks", call: handler.JWKS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/"+tc.name, nil)
			tc.call(c)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
				t.Fatalf("Cache-Control = %q, want %q", got, "public, max-age=300")
			}
		})
	}
}
