package challenge

import (
	"context"
	"net/http"
	"testing"
	"time"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/types"
)

type captchaAuthStub struct {
	cfg *types.ConnectionConfig
}

func (*captchaAuthStub) Type() string                         { return string(types.ChannelTypeCaptcha) }
func (*captchaAuthStub) ConnectionType() types.ConnectionType { return types.ConnTypeVChan }
func (s *captchaAuthStub) Prepare() *types.ConnectionConfig   { return s.cfg }
func (*captchaAuthStub) Authenticate(context.Context, *types.AuthFlow, ...any) error {
	return nil
}

type challengeACStub struct {
	probeDecision  aegisac.Decision
	strikeDecision aegisac.Decision
	resetCalls     int
}

func (s *challengeACStub) ProbeChallenge(context.Context, *types.Challenge) (aegisac.Decision, error) {
	return s.probeDecision, nil
}

func (s *challengeACStub) ProbeChallengeCreate(context.Context, *types.Challenge) (aegisac.Decision, error) {
	return aegisac.Decision{}, nil
}

func (s *challengeACStub) RecordChallengeFailure(context.Context, *types.Challenge) (aegisac.Decision, error) {
	return s.strikeDecision, nil
}

func (s *challengeACStub) ResetChallengeFailure(context.Context, *types.Challenge) {
	s.resetCalls++
}

func TestRequireCaptchaAndAccessControlDelegation(t *testing.T) {
	t.Run("attaches captcha config when registered", func(t *testing.T) {
		reg := authenticator.NewRegistry()
		reg.Register(&captchaAuthStub{
			cfg: &types.ConnectionConfig{
				Identifier: "turnstile-site-key",
				Strategy:   []string{"turnstile"},
			},
		})
		ac := &challengeACStub{
			probeDecision:  aegisac.Decision{Action: aegisac.Captcha},
			strikeDecision: aegisac.Decision{Action: aegisac.RateLimited, RetryAfter: 60},
		}
		svc := &Service{registry: reg, ac: ac}
		ch := types.NewChallenge("pallas", "iris", "staff:verify", types.ChannelTypeEmailOTP, "alice@example.com", 5*time.Minute, nil, "192.0.2.1")

		d, err := svc.Probe(t.Context(), ch)
		if err != nil || !d.Has(aegisac.Captcha) {
			t.Fatalf("Probe() = %+v, %v; want Captcha", d, err)
		}
		if err := svc.RequireCaptcha(ch); err != nil {
			t.Fatalf("RequireCaptcha() error = %v", err)
		}
		req := ch.Required[string(types.ChannelTypeCaptcha)]
		if req == nil || req.Identifier != "turnstile-site-key" || len(req.Strategy) != 1 || req.Strategy[0] != "turnstile" {
			t.Fatalf("Required = %+v", ch.Required)
		}
		fd, err := svc.RecordFailure(t.Context(), ch)
		if err != nil || !fd.Has(aegisac.RateLimited) || fd.RetryAfter != 60 {
			t.Fatalf("RecordFailure() = %+v, %v; want RateLimited", fd, err)
		}
		svc.ResetFailure(t.Context(), ch)
		if ac.resetCalls != 1 {
			t.Fatalf("resetCalls = %d, want 1", ac.resetCalls)
		}
	})

	t.Run("fails closed with 500 when captcha authenticator is missing", func(t *testing.T) {
		svc := &Service{registry: authenticator.NewRegistry(), ac: &challengeACStub{}}
		ch := types.NewChallenge("pallas", "iris", "staff:verify", types.ChannelTypeEmailOTP, "alice@example.com", 5*time.Minute, nil, "192.0.2.1")

		err := svc.RequireCaptcha(ch)
		if err == nil || autherrors.Resolve(nil, err).HTTPStatus != http.StatusInternalServerError {
			t.Fatalf("RequireCaptcha() err = %v, want 500", err)
		}
	})
}
