package password

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/go-json-experiment/json/jsontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/opaque"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
)

type identityLookupStub struct {
	grpc.ClientConnInterface
	calls int
}

func (s *identityLookupStub) Invoke(_ context.Context, method string, _, _ any, _ ...grpc.CallOption) error {
	s.calls++
	if method == hermesv1.UserService_GetIdentitiesByIdentity_FullMethodName {
		return nil
	}
	if method == hermesv1.UserService_GetDecryptedUser_FullMethodName ||
		method == hermesv1.UserService_GetByEmail_FullMethodName {
		return status.Error(codes.NotFound, "user not found")
	}
	return errors.New("unexpected lookup")
}

type handshakeStub struct {
	beginCalls   int
	beginFlowID  string
	beginConn    string
	beginUser    string
	beginKE1     string
	beginKE2     string
	beginErr     error
	finishCalls  int
	finishFlowID string
	finishConn   string
	finishUser   string
	finishProof  string
	finishInfo   *models.TUserInfo
	finishErr    error
}

func (s *handshakeStub) BeginLogin(_ context.Context, flowID, connection, principal, ke1B64 string, _ *opaque.LoginSubject) (string, error) {
	s.beginCalls++
	s.beginFlowID = flowID
	s.beginConn = connection
	s.beginUser = principal
	s.beginKE1 = ke1B64
	if s.beginErr != nil {
		return "", s.beginErr
	}
	return s.beginKE2, nil
}

func (s *handshakeStub) FinishLogin(_ context.Context, flowID, connection, principal, ke3B64 string) (*models.TUserInfo, error) {
	s.finishCalls++
	s.finishFlowID = flowID
	s.finishConn = connection
	s.finishUser = principal
	s.finishProof = ke3B64
	if s.finishErr != nil {
		return nil, s.finishErr
	}
	return s.finishInfo, nil
}

type loginProbeStub struct {
	calls     int
	principal string
	decision  aegisac.Decision
	err       error
}

func (s *loginProbeStub) ProbeLoginInit(_ context.Context, _ *types.AuthFlow, principal string) (aegisac.Decision, error) {
	s.calls++
	s.principal = principal
	return s.decision, s.err
}

func testPasswordFlow(connection string, strategies []string) *types.AuthFlow {
	flow := types.NewAuthFlow(&types.AuthRequest{
		AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"},
	}, time.Minute, time.Hour)
	flow.SetConnection(connection)
	flow.SetExtra(types.ExtraKeyStrategy, types.StrategyPassword)
	flow.ConnectionMap = map[string]*types.ConnectionConfig{
		connection: {
			Type:       types.ConnTypeIDP,
			Connection: connection,
			Strategy:   strategies,
		},
	}
	return flow
}

func TestProviderInitiateValidatesStrategyAndProbesBeforeLookup(t *testing.T) {
	t.Parallel()

	t.Run("rejects missing strategy before probe and lookup", func(t *testing.T) {
		t.Parallel()
		hermesStub := &identityLookupStub{}
		hs := &handshakeStub{}
		probe := &loginProbeStub{}
		provider := &Provider{idpType: idp.TypeStaff, hermes: hermes.New(hermesStub), handshake: hs, ac: probe}
		_, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   testPasswordFlow(idp.TypeStaff, []string{types.StrategyPassword}),
			Params: jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`),
		}, "")
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) || probe.calls != 0 || hermesStub.calls != 0 || hs.beginCalls != 0 {
			t.Fatalf("err=%v probe=%d hermes=%d begin=%d, want 400 before side effects", err, probe.calls, hermesStub.calls, hs.beginCalls)
		}
	})

	t.Run("rejects connection without password strategy", func(t *testing.T) {
		t.Parallel()
		hermesStub := &identityLookupStub{}
		hs := &handshakeStub{}
		provider := &Provider{idpType: idp.TypeStaff, hermes: hermes.New(hermesStub), handshake: hs, ac: &loginProbeStub{}}
		_, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   testPasswordFlow(idp.TypeStaff, []string{"webauthn"}),
			Params: jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`),
		}, types.StrategyPassword)
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) || hermesStub.calls != 0 || hs.beginCalls != 0 {
			t.Fatalf("err=%v hermes=%d begin=%d, want 400 when password strategy disabled", err, hermesStub.calls, hs.beginCalls)
		}
	})

	t.Run("fails closed when accessctl manager is missing", func(t *testing.T) {
		t.Parallel()
		provider := NewProvider(idp.TypeStaff, hermes.New(&identityLookupStub{}), nil, nil)
		_, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   testPasswordFlow(idp.TypeStaff, []string{types.StrategyPassword}),
			Params: jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`),
		}, types.StrategyPassword)
		if autherrors.Resolve(nil, err).HTTPStatus != http.StatusInternalServerError {
			t.Fatalf("err=%v, want 500 when accessctl is nil", err)
		}
	})

	t.Run("rate limit blocks before hermes lookup and OPRF", func(t *testing.T) {
		t.Parallel()
		hermesStub := &identityLookupStub{}
		hs := &handshakeStub{}
		probe := &loginProbeStub{decision: aegisac.Decision{Action: aegisac.RateLimited, RetryAfter: 30}}
		provider := &Provider{idpType: idp.TypeStaff, hermes: hermes.New(hermesStub), handshake: hs, ac: probe}
		_, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   testPasswordFlow(idp.TypeStaff, []string{types.StrategyPassword}),
			Params: jsontext.Value(`{"principal":" Alice@Example.COM ","ke1":"ke1"}`),
		}, types.StrategyPassword)
		if !autherrors.Is(err, autherrors.CodeRateLimited) || probe.principal != "Alice@Example.COM" || hermesStub.calls != 0 || hs.beginCalls != 0 {
			t.Fatalf("err=%v probed=%q hermes=%d begin=%d", err, probe.principal, hermesStub.calls, hs.beginCalls)
		}
	})

	t.Run("captcha decision attaches requirement and returns ErrCaptchaRequired before lookup", func(t *testing.T) {
		t.Parallel()
		hermesStub := &identityLookupStub{}
		hs := &handshakeStub{}
		flow := testPasswordFlow(idp.TypeStaff, []string{types.StrategyPassword})
		probe := &loginProbeStub{decision: aegisac.Decision{Action: aegisac.Captcha}}
		provider := &Provider{idpType: idp.TypeStaff, hermes: hermes.New(hermesStub), handshake: hs, ac: probe}
		_, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   flow,
			Params: jsontext.Value(`{"principal":"alice@example.com","ke1":"ke1"}`),
		}, types.StrategyPassword)
		if !errors.Is(err, aegisac.ErrCaptchaRequired) || hermesStub.calls != 0 || hs.beginCalls != 0 {
			t.Fatalf("err=%v hermes=%d begin=%d, want ErrCaptchaRequired before lookup", err, hermesStub.calls, hs.beginCalls)
		}
		if !slices.Contains(flow.ConnectionMap[idp.TypeStaff].Require, types.ConnCaptcha) {
			t.Fatalf("staff require = %v, want captcha", flow.ConnectionMap[idp.TypeStaff].Require)
		}
	})

	t.Run("success preserves principal case and returns ke2 options", func(t *testing.T) {
		t.Parallel()
		hermesStub := &identityLookupStub{}
		hs := &handshakeStub{beginKE2: "ke2-value"}
		provider := &Provider{idpType: idp.TypeUser, hermes: hermes.New(hermesStub), handshake: hs, ac: &loginProbeStub{}}
		flow := testPasswordFlow(idp.TypeUser, []string{types.StrategyPassword})
		resp, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   flow,
			Params: jsontext.Value(`{"principal":" Alice@Example.COM ","ke1":" ke1-value "}`),
		}, types.StrategyPassword)
		if err != nil {
			t.Fatalf("Initiate() error = %v", err)
		}
		if resp.Location != "" {
			t.Fatalf("Location = %q, want empty", resp.Location)
		}
		opts, ok := resp.Options.(map[string]any)
		if !ok || opts["ke2"] != "ke2-value" {
			t.Fatalf("Options = %#v, want ke2-value", resp.Options)
		}
		if hs.beginFlowID != flow.ID || hs.beginConn != idp.TypeUser || hs.beginUser != "Alice@Example.COM" || hs.beginKE1 != "ke1-value" {
			t.Fatalf("BeginLogin args = (%q, %q, %q, %q)", hs.beginFlowID, hs.beginConn, hs.beginUser, hs.beginKE1)
		}
	})

	t.Run("maps invalid opaque message to 400", func(t *testing.T) {
		t.Parallel()
		hs := &handshakeStub{beginErr: opaque.ErrInvalidMessage}
		provider := &Provider{idpType: idp.TypeStaff, hermes: hermes.New(&identityLookupStub{}), handshake: hs, ac: &loginProbeStub{}}
		_, err := provider.Initiate(t.Context(), &idp.InitiateContext{
			Flow:   testPasswordFlow(idp.TypeStaff, []string{types.StrategyPassword}),
			Params: jsontext.Value(`{"principal":"alice@example.com","ke1":"bad"}`),
		}, types.StrategyPassword)
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) {
			t.Fatalf("err=%v, want invalid_request", err)
		}
	})
}

func TestProviderLoginClassificationAndContext(t *testing.T) {
	t.Parallel()

	t.Run("rejects non-password strategy", func(t *testing.T) {
		t.Parallel()
		hs := &handshakeStub{}
		provider := &Provider{idpType: idp.TypeStaff, handshake: hs}
		_, err := provider.Login(t.Context(), "ke3", &idp.LoginContext{
			FlowID:    "flow-1",
			Principal: "alice@example.com",
			Strategy:  "",
		})
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) || hs.finishCalls != 0 {
			t.Fatalf("err=%v finishCalls=%d, want 400 before FinishLogin", err, hs.finishCalls)
		}
	})

	tests := []struct {
		name        string
		err         error
		wantInvalid bool
	}{
		{name: "wrong password", err: opaque.ErrInvalidCredentials, wantInvalid: true},
		{name: "expired login", err: opaque.ErrSessionNotFound, wantInvalid: true},
		{name: "redis deadline", err: context.DeadlineExceeded},
		{name: "hermes unavailable", err: errs.Unavailable(errors.New("outage"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			hs := &handshakeStub{finishErr: tt.err}
			provider := &Provider{idpType: idp.TypeStaff, handshake: hs}
			_, err := provider.Login(t.Context(), "ke3", &idp.LoginContext{
				FlowID:    "flow-1",
				Principal: " Alice@Example.COM ",
				Strategy:  types.StrategyPassword,
			})
			if hs.finishFlowID != "flow-1" || hs.finishConn != idp.TypeStaff || hs.finishUser != "Alice@Example.COM" || hs.finishProof != "ke3" {
				t.Fatalf("FinishLogin args = (%q, %q, %q, %q)", hs.finishFlowID, hs.finishConn, hs.finishUser, hs.finishProof)
			}
			if tt.wantInvalid && !autherrors.Is(err, autherrors.CodeInvalidCredentials) {
				t.Fatalf("err=%v, want invalid_credentials", err)
			}
			if !tt.wantInvalid && autherrors.Is(err, autherrors.CodeInvalidCredentials) {
				t.Fatalf("system error masked as invalid_credentials: %v", err)
			}
			if tt.name == "redis deadline" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err=%v, want context.DeadlineExceeded", err)
			}
			if tt.name == "hermes unavailable" && !errs.IsKind(err, errs.KindUnavailable) {
				t.Fatalf("err=%v, want KindUnavailable", err)
			}
		})
	}
}
