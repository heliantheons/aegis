package auth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-json-experiment/json"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticate"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/factor"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/challenge"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/aegis/rpc/hermes"
	pkgredis "github.com/heliantheons/common/redis"
)

func TestInitiateChallengeValidation(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	h := &Handler{}
	router := gin.New()
	router.POST("/api/challenge", h.InitiateChallenge)

	for _, tc := range []struct {
		name    string
		headers map[string]string
		body    map[string]any
		status  int
	}{
		{
			name: "rejects unsupported channel_type",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "mfa:verify",
				"channel_type": "unknown-channel",
				"channel":      "alice@example.com",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects captcha as standalone challenge channel_type",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "mfa:verify",
				"channel_type": "captcha",
				"channel":      "token",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects empty channel for exchange",
			body: map[string]any{
				"client_id":    "czwei",
				"audience":     "iris",
				"type":         "user:phone",
				"channel_type": "wxmp",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects empty channel for email-code on staff:email",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:email",
				"channel_type": "email-code",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects malformed email for email-code",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:reset",
				"channel_type": "email-code",
				"channel":      "not-an-email",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects malformed phone for sms-code",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "user:reset",
				"channel_type": "sms-code",
				"channel":      "abc",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects unauthenticated totp without authorization header",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:reset",
				"channel_type": "totp",
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "rejects client-supplied channel for totp",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:reset",
				"channel_type": "totp",
				"channel":      "user-1",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects unauthenticated webauthn without channel",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:verify",
				"channel_type": "webauthn",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects unauthenticated staff:email for email-code",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:email",
				"channel_type": "email-code",
				"channel":      "alice@example.com",
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "rejects unauthenticated user:email for email-code",
			body: map[string]any{
				"client_id":    "czwei",
				"audience":     "iris",
				"type":         "user:email",
				"channel_type": "email-code",
				"channel":      "bob@example.com",
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "rejects unauthenticated user:phone for wxmp exchange",
			body: map[string]any{
				"client_id":    "czwei",
				"audience":     "iris",
				"type":         "user:phone",
				"channel_type": "wxmp",
				"channel":      "wx-code-1",
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "rejects exchange channel for mfa:verify",
			body: map[string]any{
				"client_id":    "czwei",
				"audience":     "iris",
				"type":         "mfa:verify",
				"channel_type": "wxmp",
				"channel":      "wx-code-1",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects client-supplied channel for mfa:verify",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "mfa:verify",
				"channel_type": "email-code",
				"channel":      "alice@example.com",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects unauthenticated mfa:verify for email-code",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "mfa:verify",
				"channel_type": "email-code",
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "rejects malformed bearer header for totp",
			headers: map[string]string{
				"Authorization": "NotBearer token",
			},
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:reset",
				"channel_type": "totp",
			},
			status: http.StatusUnauthorized,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := json.Marshal(tc.body)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/challenge", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d, body=%s", rec.Code, tc.status, rec.Body.String())
			}
		})
	}
}

type memoryChallengeRedis struct {
	pkgredis.Client
	values      map[string]string
	rateLimited bool
}

func (r *memoryChallengeRedis) Get(_ context.Context, key string) (string, error) {
	val, ok := r.values[key]
	if !ok {
		return "", pkgredis.ErrNil
	}
	return val, nil
}

func (r *memoryChallengeRedis) Set(_ context.Context, key string, value any, _ time.Duration) error {
	if r.values == nil {
		r.values = make(map[string]string)
	}
	switch v := value.(type) {
	case string:
		r.values[key] = v
	case []byte:
		r.values[key] = string(v)
	default:
		return errors.New("unsupported redis value")
	}
	return nil
}

func (r *memoryChallengeRedis) Del(_ context.Context, keys ...string) error {
	for _, k := range keys {
		delete(r.values, k)
	}
	return nil
}

func (r *memoryChallengeRedis) Eval(_ context.Context, _ string, keys []string, _ ...any) (any, error) {
	if len(keys) > 0 && strings.Contains(keys[0], types.ACKeyPrefixChallengeFail) {
		return []any{int64(1), int64(0)}, nil
	}
	if r.rateLimited {
		return []any{int64(0), int64(1), int64(0)}, nil
	}
	return []any{int64(1), int64(-1), int64(0)}, nil
}

type stubChallengeHermesConn struct {
	grpc.ClientConnInterface
	apps       map[string]*hermesv1.Application
	users      map[string]*hermesv1.DecryptedUser
	emailUsers map[string]*hermesv1.DecryptedUser
	phoneUsers map[string]*hermesv1.DecryptedUser
	identities map[string][]*hermesv1.UserIdentity
	settings   map[string]*hermesv1.ServiceChallengeSetting
	lookupErr  error
	emailCalls int
}

func (s *stubChallengeHermesConn) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	replyMsg, ok := reply.(proto.Message)
	if !ok {
		return errors.New("unexpected reply type")
	}

	switch method {
	case hermesv1.ProvisionService_GetApplication_FullMethodName:
		req, ok := args.(*hermesv1.GetApplicationRequest)
		if !ok {
			return errors.New("unexpected app request")
		}
		app, exists := s.apps[req.GetAppId()]
		if !exists {
			return status.Error(codes.NotFound, "application not found")
		}
		proto.Merge(replyMsg, app)
		return nil
	case hermesv1.KeyService_GetKeys_FullMethodName:
		return nil
	case hermesv1.ProvisionService_GetServiceChallengeSetting_FullMethodName:
		req, ok := args.(*hermesv1.GetServiceChallengeSettingRequest)
		if !ok {
			return errors.New("unexpected challenge setting request")
		}
		setting, exists := s.settings[req.GetServiceId()+":"+req.GetType()]
		if !exists {
			return status.Error(codes.NotFound, "challenge setting not found")
		}
		proto.Merge(replyMsg, setting)
		return nil
	case hermesv1.UserService_GetDecryptedUser_FullMethodName:
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return errors.New("unexpected openid request")
		}
		u, exists := s.users[req.GetOpenid()]
		if !exists {
			return status.Error(codes.NotFound, "user not found")
		}
		proto.Merge(replyMsg, u)
		return nil
	case hermesv1.UserService_GetByEmail_FullMethodName:
		s.emailCalls++
		if s.lookupErr != nil {
			return s.lookupErr
		}
		req, ok := args.(*hermesv1.GetByEmailRequest)
		if !ok {
			return errors.New("unexpected email request")
		}
		u, ok := s.emailUsers[req.GetEmail()]
		if !ok {
			return status.Error(codes.NotFound, "user not found")
		}
		proto.Merge(replyMsg, u)
		return nil
	case hermesv1.UserService_GetByPhonePlain_FullMethodName:
		if s.lookupErr != nil {
			return s.lookupErr
		}
		req, ok := args.(*hermesv1.GetByPhonePlainRequest)
		if !ok {
			return errors.New("unexpected phone request")
		}
		u, ok := s.phoneUsers[req.GetPhone()]
		if !ok {
			return status.Error(codes.NotFound, "user not found")
		}
		proto.Merge(replyMsg, u)
		return nil
	case hermesv1.UserService_GetIdentities_FullMethodName:
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return errors.New("unexpected openid request")
		}
		proto.Merge(replyMsg, &hermesv1.IdentityList{Identities: s.identities[req.GetOpenid()]})
		return nil
	default:
		return status.Errorf(codes.Unimplemented, "unexpected method %s", method)
	}
}

type recordingEmailSender struct {
	requests []factor.SendCodeRequest
}

func (s *recordingEmailSender) SendCode(_ context.Context, req factor.SendCodeRequest) error {
	s.requests = append(s.requests, req)
	return nil
}

type recordingChallengeEvents struct {
	initiated []string
	verified  []string
	failed    []string
}

func (e *recordingChallengeEvents) PublishChallengeInitiated(_ context.Context, ch *types.Challenge, _ string) error {
	e.initiated = append(e.initiated, ch.ID)
	return nil
}

func (e *recordingChallengeEvents) PublishChallengeVerified(_ context.Context, ch *types.Challenge, _ string) {
	e.verified = append(e.verified, ch.ID)
}

func (e *recordingChallengeEvents) PublishChallengeFailed(_ context.Context, ch *types.Challenge, _ string, reason string) {
	e.failed = append(e.failed, ch.ID+":"+reason)
}

func newTestEmailChallengeHarness(t *testing.T, hermesConn *stubChallengeHermesConn) (*Handler, *recordingEmailSender, *recordingChallengeEvents, *memoryChallengeRedis) {
	t.Helper()
	redisStub := &memoryChallengeRedis{}
	hermesClient := hermes.New(hermesConn)
	cm := cache.NewManager(hermesClient, redisStub)
	t.Cleanup(cm.Close)

	ac := aegisac.NewManager(cm.Redis())
	sender := &recordingEmailSender{}
	reg := authenticator.NewRegistry()
	reg.Register(authenticate.NewFactorAuthenticator(factor.NewEmailOTPProvider(sender, cm), nil))

	chSvc := challenge.NewService(cm, reg, ac)
	ev := &recordingChallengeEvents{}
	h := &Handler{
		challengeSvc: chSvc,
		userSvc:      user.NewService(cm, hermesClient),
		events:       ev,
	}
	return h, sender, ev, redisStub
}

type stubExchangeAuthenticator struct {
	conn      string
	principal string
}

func (s *stubExchangeAuthenticator) Type() string                         { return s.conn }
func (s *stubExchangeAuthenticator) ConnectionType() types.ConnectionType { return types.ConnTypeIDP }
func (s *stubExchangeAuthenticator) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{}
}
func (s *stubExchangeAuthenticator) Authenticate(context.Context, *types.AuthFlow, ...any) error {
	return errors.New("not used")
}
func (s *stubExchangeAuthenticator) Exchange(context.Context, string) (string, error) {
	return s.principal, nil
}

func TestInitiateChallengeChannelTypeWhitelist(t *testing.T) {
	gin.SetMode(gin.TestMode)

	hermesStub := &stubChallengeHermesConn{
		apps: map[string]*hermesv1.Application{
			"piris": {AppId: "piris", DomainId: "platform"},
			"czwei": {AppId: "czwei", DomainId: "consumer"},
		},
		settings: map[string]*hermesv1.ServiceChallengeSetting{
			"iris:staff:reset": {
				ServiceId:    "iris",
				Type:         "staff:reset",
				ChannelTypes: []string{"email-code", "totp", "webauthn"},
				ExpiresIn:    300,
			},
			"iris:user:reset": {
				ServiceId:    "iris",
				Type:         "user:reset",
				ChannelTypes: []string{"sms-code", "wxmp"},
				ExpiresIn:    300,
			},
		},
	}
	h, _, _, _ := newTestEmailChallengeHarness(t, hermesStub)
	router := gin.New()
	router.POST("/api/challenge", h.InitiateChallenge)

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{
			name: "rejects unknown client_id",
			body: map[string]any{
				"client_id":    "unknown-app",
				"audience":     "iris",
				"type":         "staff:reset",
				"channel_type": "email-code",
				"channel":      "alice@example.com",
			},
		},
		{
			name: "rejects wxmp exchange for staff:reset",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "staff:reset",
				"channel_type": "wxmp",
				"channel":      "wx-code-1",
			},
		},
		{
			name: "rejects email-code for user:reset",
			body: map[string]any{
				"client_id":    "czwei",
				"audience":     "iris",
				"type":         "user:reset",
				"channel_type": "email-code",
				"channel":      "bob@example.com",
			},
		},
		{
			name: "rejects legacy reset_password type",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "reset_password",
				"channel_type": "email-code",
				"channel":      "alice@example.com",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.body)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/challenge", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400, body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChallengeSilentDropAndUnifiedVerifyError(t *testing.T) {
	gin.SetMode(gin.TestMode)

	activeEmail := "alice@example.com"
	disabledEmail := "disabled@example.com"
	consumerEmail := "bob@example.com"

	newHermes := func() *stubChallengeHermesConn {
		return &stubChallengeHermesConn{
			emailUsers: map[string]*hermesv1.DecryptedUser{
				activeEmail:   {User: &hermesv1.User{Openid: "u-alice", Status: 0}},
				disabledEmail: {User: &hermesv1.User{Openid: "u-disabled", Status: 1}},
				consumerEmail: {User: &hermesv1.User{Openid: "u-bob", Status: 0}},
			},
			identities: map[string][]*hermesv1.UserIdentity{
				"u-alice": {{Idp: "staff"}, {Idp: "user"}},
				"u-bob":   {{Idp: "user"}},
			},
		}
	}

	t.Run("rate limit rejects before querying hermes", func(t *testing.T) {
		hermesStub := newHermes()
		h, sender, ev, redisStub := newTestEmailChallengeHarness(t, hermesStub)
		redisStub.rateLimited = true
		ch := types.NewChallenge("piris", "iris", "staff:reset", types.ChannelTypeEmailOTP, "ghost@example.com", 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		err := h.initiateChallenge(t.Context(), ch)
		if !autherrors.Is(err, autherrors.CodeRateLimited) {
			t.Fatalf("initiateChallenge() error = %v, want rate_limited", err)
		}
		if hermesStub.emailCalls != 0 {
			t.Fatalf("hermes email lookup calls = %d, want 0 when rate limited", hermesStub.emailCalls)
		}
		if len(sender.requests) != 0 || len(ev.initiated) != 0 {
			t.Fatalf("rate limited request must not send or publish; emails=%d events=%d", len(sender.requests), len(ev.initiated))
		}
	})

	t.Run("staff:reset for unknown email silently drops send and returns 401 on verify", func(t *testing.T) {
		hermesStub := newHermes()
		h, sender, ev, redisStub := newTestEmailChallengeHarness(t, hermesStub)
		ch := types.NewChallenge("piris", "iris", "staff:reset", types.ChannelTypeEmailOTP, "ghost@example.com", 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		if err := h.initiateChallenge(t.Context(), ch); err != nil {
			t.Fatalf("initiateChallenge() error = %v", err)
		}
		if hermesStub.emailCalls != 1 {
			t.Fatalf("email lookup calls = %d, want 1", hermesStub.emailCalls)
		}
		if ch.RetryAfter != 60 {
			t.Fatalf("RetryAfter = %d, want 60", ch.RetryAfter)
		}
		if len(sender.requests) != 0 {
			t.Fatalf("sent %d emails, want 0", len(sender.requests))
		}
		if len(ev.initiated) != 0 {
			t.Fatalf("published %d initiated events, want 0", len(ev.initiated))
		}
		if _, hasOTP := redisStub.values[types.CacheKeyPrefixEmailOTP+ch.ID]; hasOTP {
			t.Fatal("dummy challenge must not persist an OTP")
		}

		router := gin.New()
		router.POST("/api/challenge/:cid", h.ContinueChallenge)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/challenge/"+ch.ID, strings.NewReader(`{"type":"email-code","proof":"123456"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("ContinueChallenge status = %d, want 401, body=%s", rec.Code, rec.Body.String())
		}
		if len(ev.failed) != 1 {
			t.Fatalf("failed events = %v, want 1", ev.failed)
		}
	})

	t.Run("staff:reset for disabled user silently drops send", func(t *testing.T) {
		hermesStub := newHermes()
		h, sender, ev, _ := newTestEmailChallengeHarness(t, hermesStub)
		ch := types.NewChallenge("piris", "iris", "staff:reset", types.ChannelTypeEmailOTP, disabledEmail, 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		if err := h.initiateChallenge(t.Context(), ch); err != nil {
			t.Fatalf("initiateChallenge() error = %v", err)
		}
		if len(sender.requests) != 0 || len(ev.initiated) != 0 {
			t.Fatalf("disabled user should silent drop; emails=%d events=%d", len(sender.requests), len(ev.initiated))
		}
	})

	t.Run("staff:reset silently drops when user lacks staff identity", func(t *testing.T) {
		hermesStub := newHermes()
		h, sender, ev, _ := newTestEmailChallengeHarness(t, hermesStub)
		ch := types.NewChallenge("piris", "iris", "staff:reset", types.ChannelTypeEmailOTP, consumerEmail, 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		if err := h.initiateChallenge(t.Context(), ch); err != nil {
			t.Fatalf("initiateChallenge() error = %v", err)
		}
		if len(sender.requests) != 0 || len(ev.initiated) != 0 {
			t.Fatalf("non-staff user should silent drop; emails=%d events=%d", len(sender.requests), len(ev.initiated))
		}
	})

	t.Run("staff:verify sends email for active staff user and returns 401 on wrong OTP", func(t *testing.T) {
		hermesStub := newHermes()
		h, sender, ev, _ := newTestEmailChallengeHarness(t, hermesStub)
		ch := types.NewChallenge("piris", "iris", "staff:verify", types.ChannelTypeEmailOTP, activeEmail, 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		if err := h.initiateChallenge(t.Context(), ch); err != nil {
			t.Fatalf("initiateChallenge() error = %v", err)
		}
		if len(sender.requests) != 1 || sender.requests[0].Email != activeEmail {
			t.Fatalf("sent emails = %+v, want 1 email to %s", sender.requests, activeEmail)
		}
		if len(ev.initiated) != 1 {
			t.Fatalf("initiated events = %v, want 1", ev.initiated)
		}

		router := gin.New()
		router.POST("/api/challenge/:cid", h.ContinueChallenge)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/challenge/"+ch.ID, strings.NewReader(`{"type":"email-code","proof":"000000"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("ContinueChallenge status = %d, want 401, body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("staff:email skips user existence check and sends to new email", func(t *testing.T) {
		hermesStub := newHermes()
		h, sender, ev, _ := newTestEmailChallengeHarness(t, hermesStub)
		ch := types.NewChallenge("piris", "iris", "staff:email", types.ChannelTypeEmailOTP, "brandnew@example.com", 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		if err := h.initiateChallenge(t.Context(), ch); err != nil {
			t.Fatalf("initiateChallenge() error = %v", err)
		}
		if hermesStub.emailCalls != 0 {
			t.Fatalf("staff:email should not query user existence, got %d calls", hermesStub.emailCalls)
		}
		if len(sender.requests) != 1 || len(ev.initiated) != 1 {
			t.Fatalf("staff:email should send email; emails=%d events=%d", len(sender.requests), len(ev.initiated))
		}
	})

	t.Run("mfa:verify resolves current user bound email and phone and rejects unbound or disabled users", func(t *testing.T) {
		verifiedEmail := "Alice@Example.com"
		unverifiedEmail := "pending@example.com"
		hermesStub := &stubChallengeHermesConn{
			users: map[string]*hermesv1.DecryptedUser{
				"u-verified": {
					User:  &hermesv1.User{Openid: "u-verified", Email: &verifiedEmail, EmailVerified: true, Status: 0},
					Phone: "13800138000",
				},
				"u-unverified": {
					User: &hermesv1.User{Openid: "u-unverified", Email: &unverifiedEmail, EmailVerified: false, Status: 0},
				},
				"u-disabled": {
					User:  &hermesv1.User{Openid: "u-disabled", Email: &verifiedEmail, EmailVerified: true, Status: 1},
					Phone: "13800138001",
				},
			},
		}
		h, _, _, _ := newTestEmailChallengeHarness(t, hermesStub)

		req := &challenge.InitiateRequest{Type: "mfa:verify", ChannelType: string(types.ChannelTypeEmailOTP)}
		if err := h.resolveMFADeliveryChannel(t.Context(), req, types.ChannelTypeEmailOTP, "u-verified"); err != nil {
			t.Fatalf("resolveMFADeliveryChannel(email) error = %v", err)
		}
		if req.Channel != "alice@example.com" {
			t.Fatalf("resolved email channel = %q, want alice@example.com", req.Channel)
		}

		phoneReq := &challenge.InitiateRequest{Type: "mfa:verify", ChannelType: string(types.ChannelTypeSmsOTP)}
		if err := h.resolveMFADeliveryChannel(t.Context(), phoneReq, types.ChannelTypeSmsOTP, "u-verified"); err != nil {
			t.Fatalf("resolveMFADeliveryChannel(sms) error = %v", err)
		}
		if phoneReq.Channel != "13800138000" {
			t.Fatalf("resolved phone channel = %q, want 13800138000", phoneReq.Channel)
		}

		if err := h.resolveMFADeliveryChannel(t.Context(), &challenge.InitiateRequest{}, types.ChannelTypeEmailOTP, "u-unverified"); !autherrors.Is(err, autherrors.CodeInvalidRequest) {
			t.Fatalf("unverified email error = %v, want invalid_request", err)
		}
		if err := h.resolveMFADeliveryChannel(t.Context(), &challenge.InitiateRequest{}, types.ChannelTypeSmsOTP, "u-unverified"); !autherrors.Is(err, autherrors.CodeInvalidRequest) {
			t.Fatalf("unbound phone error = %v, want invalid_request", err)
		}
		if err := h.resolveMFADeliveryChannel(t.Context(), &challenge.InitiateRequest{}, types.ChannelTypeEmailOTP, "u-disabled"); !autherrors.Is(err, autherrors.CodeAccessDenied) {
			t.Fatalf("disabled user error = %v, want access_denied", err)
		}
	})

	t.Run("hermes infrastructure error fails closed instead of silent dropping", func(t *testing.T) {
		hermesStub := newHermes()
		hermesStub.lookupErr = status.Error(codes.Unavailable, "hermes unavailable")
		h, sender, ev, _ := newTestEmailChallengeHarness(t, hermesStub)
		ch := types.NewChallenge("piris", "iris", "staff:reset", types.ChannelTypeEmailOTP, activeEmail, 5*time.Minute, map[string]int{"1m": 1}, "192.0.2.1")

		if err := h.initiateChallenge(t.Context(), ch); err == nil {
			t.Fatal("initiateChallenge() error = nil, want infrastructure error")
		}
		if len(sender.requests) != 0 || len(ev.initiated) != 0 {
			t.Fatalf("infra error must not send email or publish event; emails=%d events=%d", len(sender.requests), len(ev.initiated))
		}
	})
}

func TestExchangeChallengeValidatesTargetAccount(t *testing.T) {
	gin.SetMode(gin.TestMode)

	hermesStub := &stubChallengeHermesConn{
		apps: map[string]*hermesv1.Application{
			"czwei": {AppId: "czwei", DomainId: "consumer"},
		},
		settings: map[string]*hermesv1.ServiceChallengeSetting{
			"iris:user:reset": {
				ServiceId:    "iris",
				Type:         "user:reset",
				ChannelTypes: []string{"sms-code", "wxmp"},
				ExpiresIn:    300,
			},
		},
		phoneUsers: map[string]*hermesv1.DecryptedUser{
			"13800138000": {User: &hermesv1.User{Openid: "u-staff-only", Status: 0}, Phone: "13800138000"},
			"13800138001": {User: &hermesv1.User{Openid: "u-disabled", Status: 1}, Phone: "13800138001"},
		},
		identities: map[string][]*hermesv1.UserIdentity{
			"u-staff-only": {{Idp: "staff"}},
			"u-disabled":   {{Idp: "user"}},
		},
	}

	for _, tc := range []struct {
		name      string
		exchanged string
	}{
		{name: "rejects unknown phone on user:reset exchange", exchanged: "13999999999"},
		{name: "rejects phone without user identity on user:reset exchange", exchanged: "13800138000"},
		{name: "rejects disabled user on user:reset exchange", exchanged: "13800138001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			redisStub := &memoryChallengeRedis{}
			hermesClient := hermes.New(hermesStub)
			cm := cache.NewManager(hermesClient, redisStub)
			t.Cleanup(cm.Close)

			ac := aegisac.NewManager(cm.Redis())
			reg := authenticator.NewRegistry()
			reg.Register(&stubExchangeAuthenticator{conn: string(types.ChannelTypeWechatMP), principal: tc.exchanged})

			h := &Handler{
				challengeSvc: challenge.NewService(cm, reg, ac),
				userSvc:      user.NewService(cm, hermesClient),
			}
			router := gin.New()
			router.POST("/api/challenge", h.InitiateChallenge)

			req := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				"/api/challenge",
				strings.NewReader(`{"client_id":"czwei","audience":"iris","type":"user:reset","channel_type":"wxmp","channel":"wx-code"}`),
			)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401, body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
