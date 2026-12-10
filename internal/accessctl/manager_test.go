package accessctl

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/common/helpers"
	pkgredis "github.com/heliantheons/common/redis"
)

type storeReply struct {
	value any
	err   error
}

type scriptedStore struct {
	pkgredis.Client
	t        *testing.T
	replies  []storeReply
	evalKeys [][]string
	delKeys  []string
	delErr   error
}

func (s *scriptedStore) Eval(_ context.Context, _ string, keys []string, _ ...any) (any, error) {
	s.t.Helper()
	call := len(s.evalKeys)
	if call >= len(s.replies) {
		s.t.Fatalf("unexpected additional Eval call #%d with keys=%v", call+1, keys)
	}
	s.evalKeys = append(s.evalKeys, append([]string(nil), keys...))
	reply := s.replies[call]
	return reply.value, reply.err
}

func (s *scriptedStore) Del(_ context.Context, keys ...string) error {
	s.delKeys = append(s.delKeys, keys...)
	return s.delErr
}

func testLoginFlow(captchaVerified bool) *types.AuthFlow {
	flow := types.NewAuthFlow(&types.AuthRequest{
		AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"},
	}, time.Minute, time.Hour)
	flow.SetConnection(types.ConnStaff)
	flow.SetConnectionMap(map[string]*types.ConnectionConfig{
		types.ConnStaff:   {Type: types.ConnTypeIDP, Connection: types.ConnStaff, Strategy: []string{types.StrategyPassword}},
		types.ConnCaptcha: {Type: types.ConnTypeVChan, Connection: types.ConnCaptcha, Verified: captchaVerified},
	})
	return flow
}

func testChallenge(channelType types.ChannelType, channel, ip string, limits map[string]int) *types.Challenge {
	return types.NewChallenge("pallas", "iris", "staff:verify", channelType, channel, 5*time.Minute, limits, ip)
}

func TestActionBitmaskValues(t *testing.T) {
	if Allowed != 0 || Captcha != 1 || RateLimited != 2 {
		t.Fatalf("Action bit values = Allowed:%d Captcha:%d RateLimited:%d, want 0, 1, 2", Allowed, Captcha, RateLimited)
	}
}

func TestNewManagerRequiresRedisClient(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("NewManager(nil) did not panic")
		}
	}()
	NewManager(nil)
}

func TestProbeLoginInit(t *testing.T) {
	rateAllow := storeReply{value: []any{int64(1), int64(-1), int64(0)}}
	rateDeny := storeReply{value: []any{int64(0), int64(1), int64(0)}}
	inspectZero := storeReply{value: []any{int64(0), int64(0)}}
	inspectCaptcha := storeReply{value: []any{int64(3), int64(0)}}
	inspectLocked := storeReply{value: []any{int64(5), int64(0)}}
	outage := storeReply{err: context.DeadlineExceeded}

	for _, tt := range []struct {
		name            string
		principal       string
		captchaVerified bool
		replies         []storeReply
		wantAction      Action
		wantRetry       bool
		wantStatus      int
		wantCause       error
		wantCalls       int
	}{
		{
			name:       "allowed account and ip",
			principal:  "alice@example.com",
			replies:    []storeReply{inspectZero, rateAllow, rateAllow, rateAllow, rateAllow},
			wantAction: Allowed,
			wantCalls:  5,
		},
		{
			name:       "whitespace-only principal rejected before store access",
			principal:  " \t ",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
		},
		{
			name:       "captcha threshold reached stops before rate consumption",
			principal:  "alice@example.com",
			replies:    []storeReply{inspectCaptcha},
			wantAction: Captcha,
			wantCalls:  1,
		},
		{
			name:            "verified captcha allows request through rate check",
			principal:       "alice@example.com",
			captchaVerified: true,
			replies:         []storeReply{inspectCaptcha, rateAllow, rateAllow, rateAllow, rateAllow},
			wantAction:      Allowed,
			wantCalls:       5,
		},
		{
			name:            "locked account stays blocked even when captcha is verified",
			principal:       "alice@example.com",
			captchaVerified: true,
			replies:         []storeReply{inspectLocked},
			wantAction:      RateLimited,
			wantRetry:       true,
			wantCalls:       1,
		},
		{
			name:       "ip rate denied at peek does not charge account",
			principal:  "alice@example.com",
			replies:    []storeReply{inspectZero, rateAllow, rateDeny},
			wantAction: RateLimited,
			wantRetry:  true,
			wantCalls:  3,
		},
		{
			name:       "probe outage fails closed with 500",
			principal:  "alice@example.com",
			replies:    []storeReply{outage},
			wantStatus: http.StatusInternalServerError,
			wantCause:  context.DeadlineExceeded,
			wantCalls:  1,
		},
		{
			name:       "rate write outage fails closed with 500",
			principal:  "alice@example.com",
			replies:    []storeReply{inspectZero, rateAllow, rateAllow, outage},
			wantStatus: http.StatusInternalServerError,
			wantCause:  context.DeadlineExceeded,
			wantCalls:  4,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &scriptedStore{t: t, replies: tt.replies}
			mgr := NewManager(store)
			ctx := helpers.WithRemoteIP(t.Context(), "192.0.2.1")

			decision, err := mgr.ProbeLoginInit(ctx, testLoginFlow(tt.captchaVerified), tt.principal)
			if len(store.evalKeys) != tt.wantCalls {
				t.Fatalf("Eval calls = %d, want %d", len(store.evalKeys), tt.wantCalls)
			}
			if tt.wantStatus != 0 {
				if err == nil {
					t.Fatalf("expected error status %d, got nil", tt.wantStatus)
				}
				if status := autherrors.Resolve(nil, err).HTTPStatus; status != tt.wantStatus {
					t.Fatalf("status = %d, want %d (err=%v)", status, tt.wantStatus, err)
				}
				if tt.wantCause != nil && !errors.Is(err, tt.wantCause) {
					t.Fatalf("err = %v, want cause %v", err, tt.wantCause)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if decision.Action != tt.wantAction || (decision.RetryAfter > 0) != tt.wantRetry {
				t.Fatalf("decision = %+v, want Action=%d wantRetry=%v", decision, tt.wantAction, tt.wantRetry)
			}
		})
	}
}

func TestRecordAndResetLoginFailure(t *testing.T) {
	flow := testLoginFlow(false)

	t.Run("escalates from allowed to captcha to aggregated lock", func(t *testing.T) {
		store := &scriptedStore{
			t: t,
			replies: []storeReply{
				{value: []any{int64(2), int64(0)}},
				{value: []any{int64(3), int64(0)}},
				{value: []any{int64(5), int64(0)}},
			},
		}
		mgr := NewManager(store)

		d1, err := mgr.RecordLoginFailure(t.Context(), flow, "Alice@example.com")
		if err != nil || !d1.Allowed() {
			t.Fatalf("strike 2 = %+v, %v; want allowed", d1, err)
		}
		d2, err := mgr.RecordLoginFailure(t.Context(), flow, "Alice@example.com")
		if err != nil || d2.Action != Captcha || d2.Has(RateLimited) {
			t.Fatalf("strike 3 = %+v, %v; want Captcha only", d2, err)
		}
		d3, err := mgr.RecordLoginFailure(t.Context(), flow, "Alice@example.com")
		if err != nil || d3.Action != Captcha|RateLimited || d3.RetryAfter <= 0 {
			t.Fatalf("strike 5 = %+v, %v; want Captcha|RateLimited with retry>0", d3, err)
		}
		for _, keys := range store.evalKeys {
			for _, k := range keys {
				if strings.Contains(k, "Alice@example.com") || !strings.HasPrefix(k, types.ACKeyPrefixLoginFail) {
					t.Fatalf("unexpected login fail key: %q", k)
				}
			}
		}

		mgr.ResetLoginFailure(t.Context(), flow, "Alice@example.com")
		if len(store.delKeys) != 1 || store.delKeys[0] != store.evalKeys[0][0] {
			t.Fatalf("ResetLoginFailure deleted %v, want [%s]", store.delKeys, store.evalKeys[0][0])
		}
	})

	t.Run("failure store outage returns 500", func(t *testing.T) {
		store := &scriptedStore{t: t, replies: []storeReply{{err: context.DeadlineExceeded}}}
		mgr := NewManager(store)
		_, err := mgr.RecordLoginFailure(t.Context(), flow, "alice@example.com")
		if err == nil || autherrors.Resolve(nil, err).HTTPStatus != http.StatusInternalServerError {
			t.Fatalf("RecordLoginFailure() err = %v, want 500", err)
		}
	})
}

func TestLoginKeyPreservesPrincipalCaseAndSeparatesApplications(t *testing.T) {
	flow := testLoginFlow(false)
	const email = "Alice@Example.COM"
	key := loginAccountKey(flow, " "+email+" ")
	if key != loginAccountKey(flow, email) {
		t.Fatal("surrounding whitespace changed the failure counter key")
	}
	if key == loginAccountKey(flow, "alice@example.com") {
		t.Fatal("different principal spellings share a failure counter key")
	}
	if strings.Contains(key, email) {
		t.Fatalf("login key leaks raw principal: %q", key)
	}
	flow.Request.ClientID = "other-app"
	if key == loginAccountKey(flow, email) {
		t.Fatal("different applications share a failure counter key")
	}
}

func TestChallengeAccessControl(t *testing.T) {
	rateAllow := storeReply{value: []any{int64(1), int64(-1), int64(0)}}
	rateDeny := storeReply{value: []any{int64(0), int64(1), int64(0)}}

	t.Run("email-code defaults to captcha=0 and locks at 5", func(t *testing.T) {
		ch := testChallenge(types.ChannelTypeEmailOTP, "alice@example.com", "192.0.2.9", nil)
		store := &scriptedStore{
			t: t,
			replies: []storeReply{
				{value: []any{int64(0), int64(0)}},
				{value: []any{int64(5), int64(0)}},
			},
		}
		mgr := NewManager(store)

		d1, err := mgr.ProbeChallenge(t.Context(), ch)
		if err != nil || d1.Action != Captcha {
			t.Fatalf("email-code probe at 0 = %+v, %v; want Captcha", d1, err)
		}
		d2, err := mgr.ProbeChallenge(t.Context(), ch)
		if err != nil || d2.Action != Captcha|RateLimited || d2.RetryAfter <= 0 {
			t.Fatalf("email-code probe at 5 = %+v, %v; want Captcha|RateLimited", d2, err)
		}
	})

	t.Run("totp allows before captcha threshold then escalates", func(t *testing.T) {
		ch := testChallenge(types.ChannelTypeTOTP, "user-123", "192.0.2.9", nil)
		store := &scriptedStore{
			t: t,
			replies: []storeReply{
				{value: []any{int64(2), int64(0)}},
				{value: []any{int64(3), int64(0)}},
				{value: []any{int64(5), int64(0)}},
			},
		}
		mgr := NewManager(store)

		if d, err := mgr.ProbeChallenge(t.Context(), ch); err != nil || !d.Allowed() {
			t.Fatalf("totp probe at 2 = %+v, %v; want allowed", d, err)
		}
		if d, err := mgr.RecordChallengeFailure(t.Context(), ch); err != nil || d.Action != Captcha {
			t.Fatalf("totp strike at 3 = %+v, %v; want Captcha", d, err)
		}
		if d, err := mgr.RecordChallengeFailure(t.Context(), ch); err != nil || d.Action != Captcha|RateLimited || d.RetryAfter <= 0 {
			t.Fatalf("totp strike at 5 = %+v, %v; want Captcha|RateLimited", d, err)
		}
		mgr.ResetChallengeFailure(t.Context(), ch)
		if len(store.delKeys) != 1 || !strings.HasPrefix(store.delKeys[0], types.ACKeyPrefixChallengeFail) {
			t.Fatalf("ResetChallengeFailure delKeys = %v", store.delKeys)
		}
	})

	t.Run("challenge create probes ip and channel in one call without charging ip on channel deny", func(t *testing.T) {
		ch := testChallenge(types.ChannelTypeEmailOTP, "alice@example.com", "192.0.2.9", map[string]int{"1m": 1})
		store := &scriptedStore{
			t:       t,
			replies: []storeReply{rateAllow, rateDeny},
		}
		mgr := NewManager(store)

		d, err := mgr.ProbeChallengeCreate(t.Context(), ch)
		if err != nil || !d.Has(RateLimited) || d.RetryAfter != 60 {
			t.Fatalf("ProbeChallengeCreate() = %+v, %v; want RateLimited retry=60", d, err)
		}
		if len(store.evalKeys) != 2 {
			t.Fatalf("Eval calls = %d, want 2 (peek ip + peek channel only)", len(store.evalKeys))
		}
		for _, keys := range store.evalKeys {
			for _, k := range keys {
				if strings.Contains(k, "192.0.2.9") || strings.Contains(k, "alice@example.com") {
					t.Fatalf("challenge key leaks PII: %q", k)
				}
			}
		}
	})

	t.Run("challenge keys separate channel types for same user", func(t *testing.T) {
		totp := testChallenge(types.ChannelTypeTOTP, "user-123", "192.0.2.9", nil)
		webauthn := testChallenge(types.ChannelTypeWebAuthn, "user-123", "192.0.2.9", nil)
		if challengeTargetKey(totp) == challengeTargetKey(webauthn) {
			t.Fatal("different channel types share a challenge target key")
		}
	})
}
