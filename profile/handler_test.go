package profile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"

	"github.com/heliantheon/aegis-go/guard"
	tokendef "github.com/heliantheon/aegis-go/utilities/token"
	hermesv1 "github.com/heliantheon/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheon/aegis/rpc/hermes"
)

type fakeUserConn struct {
	grpc.ClientConnInterface
	mu          sync.Mutex
	byOpenID    map[string]*hermesv1.DecryptedUser
	byEmail     map[string]*hermesv1.DecryptedUser
	patchedHash map[string]string
}

func newFakeUserConn() *fakeUserConn {
	return &fakeUserConn{
		byOpenID:    make(map[string]*hermesv1.DecryptedUser),
		byEmail:     make(map[string]*hermesv1.DecryptedUser),
		patchedHash: make(map[string]string),
	}
}

func (f *fakeUserConn) addUser(openid, email, passwordHash string, status int32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var emailPtr, hashPtr *string
	if email != "" {
		e := email
		emailPtr = &e
	}
	if passwordHash != "" {
		h := passwordHash
		hashPtr = &h
	}
	u := &hermesv1.DecryptedUser{
		User: &hermesv1.User{
			Openid:       openid,
			Email:        emailPtr,
			PasswordHash: hashPtr,
			Status:       status,
		},
	}
	f.byOpenID[openid] = u
	if email != "" {
		f.byEmail[email] = u
	}
}

func (f *fakeUserConn) Invoke(_ context.Context, method string, request, reply any, _ ...grpc.CallOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch method {
	case hermesv1.UserService_GetDecryptedUser_FullMethodName:
		req := request.(*hermesv1.OpenIDRequest)
		u, ok := f.byOpenID[req.Openid]
		if !ok {
			return errors.New("not found")
		}
		out := reply.(*hermesv1.DecryptedUser)
		out.User = u.User
		out.Phone = u.Phone
		return nil

	case hermesv1.UserService_GetByEmail_FullMethodName:
		req := request.(*hermesv1.GetByEmailRequest)
		u, ok := f.byEmail[req.Email]
		if !ok {
			return errors.New("not found")
		}
		out := reply.(*hermesv1.DecryptedUser)
		out.User = u.User
		out.Phone = u.Phone
		return nil

	case hermesv1.UserService_PatchUser_FullMethodName:
		req := request.(*hermesv1.PatchUserRequest)
		u, ok := f.byOpenID[req.Openid]
		if !ok {
			return errors.New("not found")
		}
		if req.PasswordHash != nil {
			h := *req.PasswordHash
			u.User.PasswordHash = &h
			f.patchedHash[req.Openid] = h
		}
		return nil

	default:
		return fmt.Errorf("unexpected RPC: %s", method)
	}
}

type fakeTokenVerifier struct {
	mu     sync.Mutex
	tokens map[string]tokendef.Token
}

func (v *fakeTokenVerifier) Verify(_ context.Context, tokenString string) (tokendef.Token, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	tok, ok := v.tokens[tokenString]
	if !ok {
		return nil, errors.New("invalid or consumed token")
	}
	delete(v.tokens, tokenString)
	return tok, nil
}

type fakeResetCache struct {
	mu          sync.Mutex
	invalidated []string
}

func newFakeResetCache() *fakeResetCache {
	return &fakeResetCache{}
}

func (c *fakeResetCache) InvalidateUser(_ context.Context, openid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidated = append(c.invalidated, openid)
}

func makeChallengeToken(audience, bizType, subject string) tokendef.Token {
	return tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience(audience).
		ExpiresIn(5 * time.Minute).
		Build(tokendef.NewChallengeTokenBuilder().Subject(subject).Type(bizType))
}

func withOpenID(openid string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if openid != "" {
			uat := tokendef.NewClaimsBuilder().
				Issuer("https://aegis.example/api").
				ClientID("piris").
				Audience("iris").
				ExpiresIn(time.Hour).
				Build(tokendef.NewUserAccessTokenBuilder().OpenID(openid))
			ctx := guard.WithTokenContext(c.Request.Context(), &guard.TokenContext{
				AccessToken: uat.(tokendef.AccessToken),
			})
			c.Request = c.Request.WithContext(ctx)
		}
		c.Next()
	}
}

func postJSON(t *testing.T, router *gin.Engine, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestGetProfileIncludesHasPassword(t *testing.T) {
	gin.SetMode(gin.TestMode)
	conn := newFakeUserConn()
	conn.addUser("u-with-pw", "a@example.com", "hashed-pw", 0)
	conn.addUser("u-no-pw", "b@example.com", "", 0)

	h := NewHandler(hermes.New(conn), nil, nil, nil, "iris")

	for _, tt := range []struct {
		openid      string
		wantHasPass bool
	}{
		{"u-with-pw", true},
		{"u-no-pw", false},
	} {
		t.Run(tt.openid, func(t *testing.T) {
			r := gin.New()
			r.GET("/profile", withOpenID(tt.openid), h.GetProfile)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/profile", nil)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			var got ProfileResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.HasPassword != tt.wantHasPass {
				t.Fatalf("has_password = %v, want %v", got.HasPassword, tt.wantHasPass)
			}
		})
	}
}

func TestResetPasswordUnauthenticated(t *testing.T) {
	gin.SetMode(gin.TestMode)
	conn := newFakeUserConn()
	conn.addUser("user-1", "alice@example.com", "", 0)
	conn.addUser("user-disabled", "disabled@example.com", "", 1)

	verifier := &fakeTokenVerifier{
		tokens: map[string]tokendef.Token{
			"valid-email-token":    makeChallengeToken("iris", ChallengeTypeResetPassword, "alice@example.com"),
			"wrong-type-token":     makeChallengeToken("iris", "staff:verify", "alice@example.com"),
			"wrong-audience-token": makeChallengeToken("hermes", ChallengeTypeResetPassword, "alice@example.com"),
			"unknown-user-token":   makeChallengeToken("iris", ChallengeTypeResetPassword, "nobody@example.com"),
			"disabled-user-token":  makeChallengeToken("iris", ChallengeTypeResetPassword, "disabled@example.com"),
		},
	}
	resetCache := newFakeResetCache()
	h := NewHandler(hermes.New(conn), nil, verifier, resetCache, "iris")

	router := gin.New()
	router.POST("/api/password/reset", h.ResetPassword)

	// 密码太短不消费 token
	rec := postJSON(t, router, "/api/password/reset", map[string]any{
		"challenge_token": "valid-email-token",
		"password":        "short",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short password status = %d, want 400, body = %s", rec.Code, rec.Body.String())
	}

	// 密码超过 72 字节拒绝
	rec = postJSON(t, router, "/api/password/reset", map[string]any{
		"challenge_token": "valid-email-token",
		"password":        string(bytes.Repeat([]byte("a"), 73)),
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("too long password status = %d, want 400", rec.Code)
	}

	// 错误 challenge type / audience / 无效 token 均返回 422
	for _, tok := range []string{"wrong-type-token", "wrong-audience-token", "nonexistent"} {
		rec = postJSON(t, router, "/api/password/reset", map[string]any{
			"challenge_token": tok,
			"password":        "NewSecurePass123",
		})
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("token %q status = %d, want 422, body = %s", tok, rec.Code, rec.Body.String())
		}
	}

	// 未注册邮箱返回 404
	rec = postJSON(t, router, "/api/password/reset", map[string]any{
		"challenge_token": "unknown-user-token",
		"password":        "NewSecurePass123",
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown user status = %d, want 404, body = %s", rec.Code, rec.Body.String())
	}

	// 禁用用户返回 403
	rec = postJSON(t, router, "/api/password/reset", map[string]any{
		"challenge_token": "disabled-user-token",
		"password":        "NewSecurePass123",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled user status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}

	// 合法 token 成功重置密码
	rec = postJSON(t, router, "/api/password/reset", map[string]any{
		"challenge_token": "valid-email-token",
		"password":        "NewSecurePass123",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid reset status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	storedHash := conn.patchedHash["user-1"]
	if err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte("NewSecurePass123")); err != nil {
		t.Fatalf("stored password hash mismatch: %v", err)
	}
	if len(resetCache.invalidated) != 1 || resetCache.invalidated[0] != "user-1" {
		t.Fatalf("invalidated users = %v, want [user-1]", resetCache.invalidated)
	}

	// 重放同一 token 返回 422
	rec = postJSON(t, router, "/api/password/reset", map[string]any{
		"challenge_token": "valid-email-token",
		"password":        "AnotherPass456",
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("replayed token status = %d, want 422, body = %s", rec.Code, rec.Body.String())
	}
}

func TestResetOwnPasswordAuthenticated(t *testing.T) {
	gin.SetMode(gin.TestMode)
	conn := newFakeUserConn()
	conn.addUser("user-1", "alice@example.com", "", 0)
	conn.addUser("user-2", "bob@example.com", "", 0)

	verifier := &fakeTokenVerifier{
		tokens: map[string]tokendef.Token{
			"alice-email-token": makeChallengeToken("iris", ChallengeTypeResetPassword, "ALICE@example.com"),
			"alice-totp-token":  makeChallengeToken("iris", ChallengeTypeResetPassword, "user-1"),
			"bob-email-token":   makeChallengeToken("iris", ChallengeTypeResetPassword, "bob@example.com"),
		},
	}
	resetCache := newFakeResetCache()
	h := NewHandler(hermes.New(conn), nil, verifier, resetCache, "iris")

	router := gin.New()
	router.POST("/api/profile/password/reset", withOpenID("user-1"), h.ResetOwnPassword)

	// 其他用户的 challenge token 不能重置当前登录用户的密码
	rec := postJSON(t, router, "/api/profile/password/reset", map[string]any{
		"challenge_token": "bob-email-token",
		"password":        "NewSecurePass123",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-user token status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}

	// 邮箱 challenge token（忽略大小写）重置成功
	rec = postJSON(t, router, "/api/profile/password/reset", map[string]any{
		"challenge_token": "alice-email-token",
		"password":        "EmailResetPass1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("own email reset status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	if err := bcrypt.CompareHashAndPassword([]byte(conn.patchedHash["user-1"]), []byte("EmailResetPass1")); err != nil {
		t.Fatalf("email reset password hash mismatch: %v", err)
	}

	// TOTP/WebAuthn challenge token（subject=openid）重置成功
	rec = postJSON(t, router, "/api/profile/password/reset", map[string]any{
		"challenge_token": "alice-totp-token",
		"password":        "TotpResetPass2",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("own totp reset status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	if err := bcrypt.CompareHashAndPassword([]byte(conn.patchedHash["user-1"]), []byte("TotpResetPass2")); err != nil {
		t.Fatalf("totp reset password hash mismatch: %v", err)
	}
}
