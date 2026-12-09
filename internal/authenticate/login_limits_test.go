package authenticate

import (
	"context"
	"errors"
	"net/http"
	"testing"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/throttle"
)

type limiterStub struct {
	peekAllowed bool
	allowCalls  int
	denyCall    int
	probeErr    error
	allowErr    error
}

func (s *limiterStub) Peek(context.Context, string, map[string]int) (*throttle.Result, error) {
	return &throttle.Result{Allowed: s.peekAllowed, RetryAfter: 20}, s.probeErr
}

func (s *limiterStub) Allow(context.Context, string, map[string]int) (*throttle.Result, error) {
	s.allowCalls++
	return &throttle.Result{Allowed: s.allowCalls != s.denyCall, RetryAfter: 20}, s.allowErr
}

func TestPasswordInitializationLimits(t *testing.T) {
	for _, tt := range []struct {
		name      string
		principal string
		locked    bool
		denyCall  int
		probeErr  error
		allowErr  error
		calls     int
		status    int
	}{
		{"allowed account and ip", "alice@example.com", false, 0, nil, nil, 2, 0},
		{"whitespace-only principal", " \t ", false, 0, nil, nil, 0, http.StatusBadRequest},
		{"failure lock", "alice@example.com", true, 0, nil, nil, 0, http.StatusTooManyRequests},
		{"account rate", "alice@example.com", false, 1, nil, nil, 1, http.StatusTooManyRequests},
		{"ip rate", "alice@example.com", false, 2, nil, nil, 2, http.StatusTooManyRequests},
		{"read outage", "alice@example.com", false, 0, context.DeadlineExceeded, nil, 0, http.StatusInternalServerError},
		{"write outage", "alice@example.com", false, 0, nil, context.DeadlineExceeded, 1, http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limiter := &limiterStub{peekAllowed: !tt.locked, denyCall: tt.denyCall, probeErr: tt.probeErr, allowErr: tt.allowErr}
			access := &LoginAccess{requests: limiter}
			err := access.probePasswordLogin(helpers.WithRemoteIP(t.Context(), "192.0.2.1"), passwordFlow(), tt.principal)
			var status int
			if err != nil {
				status = autherrors.Resolve(nil, err).HTTPStatus
			}
			if limiter.allowCalls != tt.calls || status != tt.status {
				t.Fatalf("error=%v, status=%d, requests recorded=%d; want status=%d, requests recorded=%d", err, status, limiter.allowCalls, tt.status, tt.calls)
			}
			if (tt.probeErr != nil || tt.allowErr != nil) && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("limiter failure lost cause: %v", err)
			}
		})
	}
}

func TestPasswordFailureKeyPreservesPrincipalCaseAndSeparatesApplications(t *testing.T) {
	flow := passwordFlow()
	const email = "Alice@Example.COM"
	key := buildACPolicy(flow, " "+email+" ").Key
	if key != buildACPolicy(flow, email).Key {
		t.Fatal("surrounding whitespace changed the failure counter")
	}
	if key == buildACPolicy(flow, "alice@example.com").Key {
		t.Fatal("different principal spellings share a failure counter")
	}
	flow.Request.ClientID = "other-app"
	if key == buildACPolicy(flow, email).Key {
		t.Fatal("different applications share failure counter")
	}
}
