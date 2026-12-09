package authenticate

import (
	"context"
	"errors"
	"testing"
	"time"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/common/accessctl"
	"github.com/heliantheons/common/errs"
)

type authenticationStub struct {
	success bool
	err     error
}

func (*authenticationStub) Type() string                         { return types.ConnStaff }
func (*authenticationStub) ConnectionType() types.ConnectionType { return types.ConnTypeIDP }
func (*authenticationStub) Prepare() *types.ConnectionConfig     { return &types.ConnectionConfig{} }
func (s *authenticationStub) Authenticate(context.Context, *types.AuthFlow, ...any) (bool, error) {
	return s.success, s.err
}

type strikeStub struct {
	calls  int
	action accessctl.ACAction
}

func (s *strikeStub) Strike(context.Context, *accessctl.Policy) (accessctl.ACAction, int) {
	s.calls++
	return s.action, 30
}

func passwordFlow() *types.AuthFlow {
	flow := types.NewAuthFlow(&types.AuthRequest{AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"}}, time.Minute, time.Hour)
	flow.Connection = types.ConnStaff
	return flow
}

func TestAuthenticationFailuresAreCountedButSystemErrorsAreNot(t *testing.T) {
	for _, tt := range []struct {
		name    string
		success bool
		err     error
		strikes int
	}{
		{"success", true, nil, 0},
		{"false without error", false, nil, 1},
		{"invalid credentials", false, autherrors.NewInvalidCredentials("bad proof"), 1},
		{"invalid token", false, autherrors.NewInvalidToken("bad proof"), 1},
		{"system unavailable", false, errs.Unavailable(errors.New("private outage")), 0},
		{"deadline", false, context.DeadlineExceeded, 0},
		{"malformed input", false, autherrors.NewInvalidRequest("bad input"), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			registry := authenticator.NewRegistry()
			registry.Register(&authenticationStub{success: tt.success, err: tt.err})
			counter := &strikeStub{}
			svc := &Service{limits: &LoginAccess{failures: counter}}
			success, err := svc.Authenticate(t.Context(), passwordFlow(), "proof", "Alice@example.com", "password", "uid")
			if success != tt.success || !errors.Is(err, tt.err) || counter.calls != tt.strikes {
				t.Fatalf("Authenticate() = %v, %v; strikes=%d, want %v, %v; strikes=%d", success, err, counter.calls, tt.success, tt.err, tt.strikes)
			}
		})
	}
}

func TestFailureThresholdReturns429(t *testing.T) {
	registry := authenticator.NewRegistry()
	registry.Register(&authenticationStub{err: autherrors.NewInvalidCredentials("bad proof")})
	counter := &strikeStub{action: accessctl.ACRateLimited}
	svc := &Service{limits: &LoginAccess{failures: counter}}
	_, err := svc.Authenticate(t.Context(), passwordFlow(), "proof", "alice@example.com")
	if counter.calls != 1 || !autherrors.Is(err, autherrors.CodeRateLimited) {
		t.Fatalf("Authenticate() error=%v, strikes=%d, want rate limit after one strike", err, counter.calls)
	}
}
