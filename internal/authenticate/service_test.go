package authenticate

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-json-experiment/json/jsontext"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/errs"
	pkgredis "github.com/heliantheons/common/redis"
)

type authenticationStub struct {
	connType types.ConnectionType
	name     string
	success  bool
	err      error
}

func (s *authenticationStub) Type() string {
	if s.name != "" {
		return s.name
	}
	return types.ConnStaff
}

func (s *authenticationStub) ConnectionType() types.ConnectionType {
	if s.connType != "" {
		return s.connType
	}
	return types.ConnTypeIDP
}

func (s *authenticationStub) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{
		Type:       s.ConnectionType(),
		Connection: s.Type(),
		Identifier: "site-key-1",
		Strategy:   []string{"turnstile"},
	}
}

func (s *authenticationStub) Authenticate(context.Context, *types.AuthFlow, ...any) (bool, error) {
	return s.success, s.err
}

type loginACStub struct {
	probeDecision      aegisac.Decision
	probeErr           error
	probeInitDecision  aegisac.Decision
	probeInitErr       error
	strikeDecision     aegisac.Decision
	strikeErr          error
	probeCalls         int
	probeInitCalls     int
	probeInitPrincipal string
	strikeCalls        int
	resetCalls         int
}

func (s *loginACStub) ProbeLogin(context.Context, *types.AuthFlow, string) (aegisac.Decision, error) {
	s.probeCalls++
	return s.probeDecision, s.probeErr
}

func (s *loginACStub) ProbeLoginInit(_ context.Context, _ *types.AuthFlow, principal string) (aegisac.Decision, error) {
	s.probeInitCalls++
	s.probeInitPrincipal = principal
	return s.probeInitDecision, s.probeInitErr
}

func (s *loginACStub) RecordLoginFailure(context.Context, *types.AuthFlow, string) (aegisac.Decision, error) {
	s.strikeCalls++
	return s.strikeDecision, s.strikeErr
}

func (s *loginACStub) ResetLoginFailure(context.Context, *types.AuthFlow, string) {
	s.resetCalls++
}

type initiateProviderStub struct {
	conn       string
	calls      int
	loginCalls int
	resp       *idp.InitiateResponse
	err        error
}

func (p *initiateProviderStub) Type() string { return p.conn }
func (p *initiateProviderStub) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{Connection: p.conn}
}
func (p *initiateProviderStub) Initiate(context.Context, *types.AuthFlow, jsontext.Value) (*idp.InitiateResponse, error) {
	p.calls++
	return p.resp, p.err
}
func (p *initiateProviderStub) Login(context.Context, *types.AuthFlow, string, ...any) (*models.TUserInfo, error) {
	p.loginCalls++
	return nil, errors.New("not used")
}
func (*initiateProviderStub) Resolve(context.Context, string) (*models.TUserInfo, error) {
	return nil, errors.New("not used")
}
func (*initiateProviderStub) FetchAdditionalInfo(context.Context, string, ...any) (*idp.AdditionalInfo, error) {
	return nil, errors.New("not used")
}

type strategyProviderStub struct {
	initiateProviderStub
	strategies []string
}

func (p *strategyProviderStub) Strategies() []string { return p.strategies }

func passwordFlow() *types.AuthFlow {
	flow := types.NewAuthFlow(&types.AuthRequest{AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"}}, time.Minute, time.Hour)
	flow.SetConnection(types.ConnStaff)
	flow.SetExtra(types.ExtraKeyStrategy, types.StrategyPassword)
	flow.SetConnectionMap(map[string]*types.ConnectionConfig{
		types.ConnStaff: {
			Type:       types.ConnTypeIDP,
			Connection: types.ConnStaff,
			Strategy:   []string{types.StrategyPassword},
		},
	})
	return flow
}

func TestAuthenticationFailuresAreCountedButSystemErrorsAreNot(t *testing.T) {
	for _, tt := range []struct {
		name    string
		success bool
		err     error
		strikes int
		resets  int
	}{
		{"success", true, nil, 0, 1},
		{"false without error", false, nil, 1, 0},
		{"invalid credentials", false, autherrors.NewInvalidCredentials("bad proof"), 1, 0},
		{"invalid token", false, autherrors.NewInvalidToken("bad proof"), 1, 0},
		{"system unavailable", false, errs.Unavailable(errors.New("private outage")), 0, 0},
		{"deadline", false, context.DeadlineExceeded, 0, 0},
		{"malformed input", false, autherrors.NewInvalidRequest("bad input"), 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			registry := authenticator.NewRegistry()
			registry.Register(&authenticationStub{success: tt.success, err: tt.err})
			ac := &loginACStub{}
			svc := &Service{ac: ac}
			success, err := svc.Authenticate(t.Context(), passwordFlow(), "proof", "Alice@example.com", "password")
			if success != tt.success || !errors.Is(err, tt.err) || ac.strikeCalls != tt.strikes || ac.resetCalls != tt.resets {
				t.Fatalf("Authenticate() = %v, %v; strikes=%d resets=%d, want %v, %v; strikes=%d resets=%d",
					success, err, ac.strikeCalls, ac.resetCalls, tt.success, tt.err, tt.strikes, tt.resets)
			}
		})
	}
}

func TestFailureThresholdsTriggerCaptchaAndRateLimit(t *testing.T) {
	t.Run("captcha threshold attaches captcha requirement and resets verified flag", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		registry.Register(&authenticationStub{err: autherrors.NewInvalidCredentials("bad proof")})
		registry.Register(&authenticationStub{name: types.ConnCaptcha, connType: types.ConnTypeVChan})

		flow := passwordFlow()
		flow.ConnectionMap[types.ConnCaptcha] = &types.ConnectionConfig{
			Type:       types.ConnTypeVChan,
			Connection: types.ConnCaptcha,
			Verified:   true,
		}
		ac := &loginACStub{strikeDecision: aegisac.Decision{Action: aegisac.Captcha}}
		svc := &Service{ac: ac}

		_, err := svc.Authenticate(t.Context(), flow, "proof", "alice@example.com")
		if !errors.Is(err, aegisac.ErrCaptchaRequired) {
			t.Fatalf("Authenticate() err = %v, want ErrCaptchaRequired", err)
		}
		if !slices.Contains(flow.ConnectionMap[types.ConnStaff].Require, types.ConnCaptcha) {
			t.Fatalf("staff require = %v, want %q", flow.ConnectionMap[types.ConnStaff].Require, types.ConnCaptcha)
		}
		if flow.ConnectionMap[types.ConnCaptcha].Verified {
			t.Fatal("captcha.Verified was not reset to false after failure")
		}
	})

	t.Run("lock threshold returns 429 even when captcha bit is also set", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		registry.Register(&authenticationStub{err: autherrors.NewInvalidCredentials("bad proof")})
		ac := &loginACStub{
			strikeDecision: aegisac.Decision{Action: aegisac.Captcha | aegisac.RateLimited, RetryAfter: 30},
		}
		svc := &Service{ac: ac}

		_, err := svc.Authenticate(t.Context(), passwordFlow(), "proof", "alice@example.com")
		if ac.strikeCalls != 1 || !autherrors.Is(err, autherrors.CodeRateLimited) {
			t.Fatalf("Authenticate() error=%v, strikes=%d, want 429 after one strike", err, ac.strikeCalls)
		}
	})

	t.Run("locked account rejected during pre-check before authenticator runs", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		registry.Register(&authenticationStub{success: true})
		ac := &loginACStub{
			probeDecision: aegisac.Decision{Action: aegisac.RateLimited, RetryAfter: 45},
		}
		svc := &Service{ac: ac}

		passed, err := svc.Authenticate(t.Context(), passwordFlow(), "proof", "alice@example.com")
		if passed || !autherrors.Is(err, autherrors.CodeRateLimited) || ac.resetCalls != 0 {
			t.Fatalf("Authenticate() = %v, %v (resets=%d); want locked 429", passed, err, ac.resetCalls)
		}
	})

	t.Run("vchan authentication skips login access control", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		registry.Register(&authenticationStub{name: types.ConnCaptcha, connType: types.ConnTypeVChan, success: true})
		flow := passwordFlow()
		flow.SetConnection(types.ConnCaptcha)
		ac := &loginACStub{probeErr: errors.New("must not be called")}
		svc := &Service{ac: ac}

		passed, err := svc.Authenticate(t.Context(), flow, "turnstile-token")
		if !passed || err != nil || ac.probeCalls != 0 || ac.resetCalls != 0 {
			t.Fatalf("captcha Authenticate() = %v, %v (probes=%d resets=%d)", passed, err, ac.probeCalls, ac.resetCalls)
		}
	})
}

func TestSetConnectionsIncludesGlobalCaptchaForDynamicChallenge(t *testing.T) {
	registry := authenticator.NewRegistry()
	registry.Register(&authenticationStub{name: types.ConnStaff, connType: types.ConnTypeIDP})
	registry.Register(&authenticationStub{name: types.ConnCaptcha, connType: types.ConnTypeVChan})

	strategy := types.StrategyPassword
	svc := &Service{}
	conns := svc.SetConnections([]*models.ApplicationIDPConfig{{Type: types.ConnStaff, Strategy: &strategy}})
	if _, ok := conns[types.ConnCaptcha]; !ok {
		t.Fatalf("SetConnections() omitted global captcha vchan: %v", conns)
	}
	if slices.Contains(conns[types.ConnStaff].Require, types.ConnCaptcha) {
		t.Fatalf("SetConnections() unexpectedly forced captcha in staff.Require: %v", conns[types.ConnStaff].Require)
	}
}

func TestInitiateAccessControl(t *testing.T) {
	t.Run("rejects provider without Initiator before probing accessctl", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		registry.Register(NewIDPAuthenticator(&failingIDPProvider{}))
		ac := &loginACStub{probeInitDecision: aegisac.Decision{Action: aegisac.RateLimited, RetryAfter: 30}}
		svc := &Service{ac: ac}

		_, err := svc.Initiate(t.Context(), passwordFlow(), jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`))
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) || ac.probeInitCalls != 0 {
			t.Fatalf("Initiate() err=%v probeInit=%d, want 400 before probe", err, ac.probeInitCalls)
		}
	})

	t.Run("rejects disabled strategy before probing accessctl or provider", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		provider := &initiateProviderStub{conn: types.ConnStaff}
		registry.Register(NewIDPAuthenticator(provider))
		ac := &loginACStub{probeInitDecision: aegisac.Decision{Action: aegisac.RateLimited, RetryAfter: 30}}
		svc := &Service{ac: ac}
		flow := passwordFlow()
		flow.SetExtra(types.ExtraKeyStrategy, "")

		_, err := svc.Initiate(t.Context(), flow, jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`))
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) || ac.probeInitCalls != 0 || provider.calls != 0 {
			t.Fatalf("Initiate() err=%v probeInit=%d provider=%d, want 400 before probe", err, ac.probeInitCalls, provider.calls)
		}
	})

	t.Run("rate limit blocks before provider runs and trims principal", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		provider := &initiateProviderStub{conn: types.ConnStaff}
		registry.Register(NewIDPAuthenticator(provider))
		ac := &loginACStub{probeInitDecision: aegisac.Decision{Action: aegisac.RateLimited, RetryAfter: 30}}
		svc := &Service{ac: ac}

		_, err := svc.Initiate(t.Context(), passwordFlow(), jsontext.Value(`{"principal":" Alice@Example.COM ","ke1":"ke1"}`))
		if !autherrors.Is(err, autherrors.CodeRateLimited) || ac.probeInitPrincipal != "Alice@Example.COM" || provider.calls != 0 {
			t.Fatalf("Initiate() err=%v principal=%q provider=%d, want 429 before provider", err, ac.probeInitPrincipal, provider.calls)
		}
	})

	t.Run("captcha decision attaches requirement and returns ErrCaptchaRequired before provider", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		provider := &initiateProviderStub{conn: types.ConnStaff}
		registry.Register(NewIDPAuthenticator(provider))
		ac := &loginACStub{probeInitDecision: aegisac.Decision{Action: aegisac.Captcha}}
		svc := &Service{ac: ac}
		flow := passwordFlow()

		_, err := svc.Initiate(t.Context(), flow, jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`))
		if !errors.Is(err, aegisac.ErrCaptchaRequired) || provider.calls != 0 {
			t.Fatalf("Initiate() err=%v provider=%d, want ErrCaptchaRequired before provider", err, provider.calls)
		}
		if !slices.Contains(flow.ConnectionMap[types.ConnStaff].Require, types.ConnCaptcha) {
			t.Fatalf("staff require = %v, want captcha", flow.ConnectionMap[types.ConnStaff].Require)
		}
	})

	t.Run("skips probe when params has no principal", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		provider := &initiateProviderStub{conn: idp.TypeGoogle, resp: &idp.InitiateResponse{Location: "https://accounts.google.com/auth"}}
		registry.Register(NewIDPAuthenticator(provider))
		ac := &loginACStub{probeInitErr: errors.New("must not be called")}
		svc := &Service{ac: ac}
		flow := types.NewAuthFlow(&types.AuthRequest{AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"}}, time.Minute, time.Hour)
		flow.SetConnection(idp.TypeGoogle)
		flow.SetConnectionMap(map[string]*types.ConnectionConfig{
			idp.TypeGoogle: {Type: types.ConnTypeIDP, Connection: idp.TypeGoogle},
		})

		resp, err := svc.Initiate(t.Context(), flow, nil)
		if err != nil || resp == nil || resp.Location == "" || ac.probeInitCalls != 0 || provider.calls != 1 {
			t.Fatalf("Initiate() = %+v, %v (probeInit=%d provider=%d)", resp, err, ac.probeInitCalls, provider.calls)
		}
	})

	t.Run("rejects strategy-driven provider when ConnectionMap disables password strategy", func(t *testing.T) {
		registry := authenticator.NewRegistry()
		provider := &strategyProviderStub{
			initiateProviderStub: initiateProviderStub{conn: types.ConnStaff},
			strategies:           []string{types.StrategyPassword},
		}
		registry.Register(NewIDPAuthenticator(provider))
		ac := &loginACStub{
			probeInitErr: errors.New("must not be called"),
			probeErr:     errors.New("must not be called"),
		}
		svc := &Service{ac: ac}

		// ConnectionMap has delegate only (Strategy empty): both Initiate and Authenticate must reject before accessctl/provider.
		flow := passwordFlow()
		flow.ConnectionMap[types.ConnStaff].Strategy = nil

		if _, err := svc.Initiate(t.Context(), flow, jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`)); !autherrors.Is(err, autherrors.CodeInvalidRequest) || ac.probeInitCalls != 0 || provider.calls != 0 {
			t.Fatalf("Initiate() with disabled strategy err=%v probeInit=%d provider=%d, want 400 before probe", err, ac.probeInitCalls, provider.calls)
		}
		if _, err := svc.Authenticate(t.Context(), flow, "ke3", "alice@example.com", types.StrategyPassword); !autherrors.Is(err, autherrors.CodeInvalidRequest) || ac.probeCalls != 0 || ac.strikeCalls != 0 || provider.loginCalls != 0 {
			t.Fatalf("Authenticate() with disabled strategy err=%v probe=%d strikes=%d login=%d, want 400 before probe", err, ac.probeCalls, ac.strikeCalls, provider.loginCalls)
		}

		// Enabled in ConnectionMap, but request omits strategy: Authenticate must also reject before accessctl/provider.
		flow.ConnectionMap[types.ConnStaff].Strategy = []string{types.StrategyPassword}
		flow.SetExtra(types.ExtraKeyStrategy, "")
		if _, err := svc.Authenticate(t.Context(), flow, "ke3", "alice@example.com", ""); !autherrors.Is(err, autherrors.CodeInvalidRequest) || ac.probeCalls != 0 || ac.strikeCalls != 0 || provider.loginCalls != 0 {
			t.Fatalf("Authenticate() with missing strategy err=%v probe=%d strikes=%d login=%d, want 400 before probe", err, ac.probeCalls, ac.strikeCalls, provider.loginCalls)
		}
	})
}

type staticFlowRedis struct {
	pkgredis.Client
	payload string
}

func (r *staticFlowRedis) Get(context.Context, string) (string, error) {
	return r.payload, nil
}

func TestGetFlowValidatesInvariantsAtBoundary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		payload string
		wantErr bool
	}{
		{
			name:    "missing id",
			payload: `{"request":{"client_id":"pallas"}}`,
			wantErr: true,
		},
		{
			name:    "missing request",
			payload: `{"id":"flow-1"}`,
			wantErr: true,
		},
		{
			name:    "valid flow",
			payload: `{"id":"flow-1","request":{"client_id":"pallas"}}`,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			manager := cache.NewManager(nil, &staticFlowRedis{payload: tt.payload})
			t.Cleanup(manager.Close)
			svc := &Service{cache: manager}

			flow, err := svc.GetFlow(t.Context(), "flow-1")
			if (err != nil) != tt.wantErr {
				t.Fatalf("GetFlow() err = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr {
				validated := svc.GetAndValidateFlow(t.Context(), "flow-1")
				if !validated.Failed() || validated.Error == nil || validated.Error.Code != autherrors.CodeFlowNotFound {
					t.Fatalf("GetAndValidateFlow() = %+v, want failed with CodeFlowNotFound", validated)
				}
				return
			}
			if flow == nil || flow.ID != "flow-1" || flow.Request == nil || flow.Request.ClientID != "pallas" {
				t.Fatalf("GetFlow() = %+v, want complete flow", flow)
			}
		})
	}
}
