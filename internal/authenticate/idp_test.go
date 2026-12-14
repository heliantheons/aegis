package authenticate

import (
	"context"
	"errors"
	"testing"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/errs"
)

type failingIDPProvider struct {
	err           error
	lastFlowID    string
	lastPrincipal string
	lastStrategy  string
}

func (*failingIDPProvider) Type() string                     { return idp.TypeStaff }
func (*failingIDPProvider) Prepare() *types.ConnectionConfig { return &types.ConnectionConfig{} }
func (p *failingIDPProvider) Login(_ context.Context, flow *types.AuthFlow, _ string, params ...any) (*models.TUserInfo, error) {
	p.lastFlowID = flow.ID
	p.lastPrincipal, _ = idp.LoginPrincipal(params...)
	p.lastStrategy = idp.LoginStrategy(params...)
	return nil, p.err
}
func (*failingIDPProvider) Resolve(context.Context, string) (*models.TUserInfo, error) {
	return nil, errors.New("not used")
}
func (*failingIDPProvider) FetchAdditionalInfo(context.Context, string, ...any) (*idp.AdditionalInfo, error) {
	return nil, errors.New("not used")
}

func TestIDPProviderFailureClassificationAndStrikes(t *testing.T) {
	for _, tt := range []struct {
		name    string
		err     error
		strikes int
	}{
		{"invalid credentials", autherrors.NewInvalidCredentials("authentication failed"), 1},
		{"invalid token", autherrors.NewInvalidToken("expired"), 1},
		{"invalid request", autherrors.NewInvalidRequest("missing strategy"), 0},
		{"redis deadline", context.DeadlineExceeded, 0},
		{"hermes unavailable", errs.Unavailable(errors.New("outage")), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider := &failingIDPProvider{err: tt.err}
			registry := authenticator.NewRegistry()
			registry.Register(NewIDPAuthenticator(provider))
			counter := &loginACStub{}
			svc := &Service{ac: counter}
			flow := passwordFlow()
			_, err := svc.Authenticate(t.Context(), flow, "proof", "alice@example.com", "password")
			if provider.lastFlowID != flow.ID || provider.lastPrincipal != "alice@example.com" || provider.lastStrategy != "password" {
				t.Fatalf("Login args = (%q, %q, %q)", provider.lastFlowID, provider.lastPrincipal, provider.lastStrategy)
			}
			if counter.strikeCalls != tt.strikes {
				t.Fatalf("strikes=%d, want %d; error=%v", counter.strikeCalls, tt.strikes, err)
			}
			if tt.strikes == 1 && !autherrors.Is(err, autherrors.CodeInvalidCredentials) && !autherrors.Is(err, autherrors.CodeInvalidToken) {
				t.Fatalf("credential error not preserved: %v", err)
			}
			if tt.strikes == 0 && !errors.Is(err, tt.err) {
				t.Fatalf("non-strike error cause lost: %v", err)
			}
		})
	}
}
