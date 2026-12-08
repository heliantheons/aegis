package errors

import (
	"context"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/heliantheons/common/errs"
)

func TestResolvePreservesClientAuthErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login", nil)

	rateLimited := NewTooManyRequests(42)
	got := Resolve(c, rateLimited)
	if got != rateLimited {
		t.Fatalf("Resolve() = %#v, want original %#v", got, rateLimited)
	}
	if len(c.Errors) != 0 {
		t.Fatalf("client AuthError unexpectedly recorded gin errors: %v", c.Errors)
	}
}

func TestResolveTranslatesCommonErrsAndRedactsServerFailures(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tc := range []struct {
		name         string
		err          error
		wantStatus   int
		wantCode     string
		wantMessage  string
		wantGinError bool
	}{
		{
			name:         "client not found from common/errs",
			err:          errs.Wrap(errs.KindNotFound, "user not found", stderrors.New("sql: no rows")),
			wantStatus:   http.StatusNotFound,
			wantCode:     "not_found",
			wantMessage:  "user not found",
			wantGinError: false,
		},
		{
			name:         "plain Go error redacted as 500 server_error",
			err:          stderrors.New("redis: connection refused 10.0.0.5:6379"),
			wantStatus:   http.StatusInternalServerError,
			wantCode:     CodeServerError,
			wantMessage:  errs.KindInternal.DefaultMessage(),
			wantGinError: true,
		},
		{
			name:         "upstream unavailable mapped to 503 server_error without detail",
			err:          errs.Unavailable(stderrors.New("hermes dial tcp refused")),
			wantStatus:   http.StatusServiceUnavailable,
			wantCode:     CodeServerError,
			wantMessage:  errs.KindUnavailable.DefaultMessage(),
			wantGinError: true,
		},
		{
			name:         "context deadline exceeded mapped to 504 server_error",
			err:          context.DeadlineExceeded,
			wantStatus:   http.StatusGatewayTimeout,
			wantCode:     CodeServerError,
			wantMessage:  errs.KindDeadlineExceeded.DefaultMessage(),
			wantGinError: true,
		},
		{
			name:         "5xx AuthError still redacted and recorded",
			err:          New(http.StatusInternalServerError, CodeServerError, "secret internal detail"),
			wantStatus:   http.StatusInternalServerError,
			wantCode:     CodeServerError,
			wantMessage:  errs.KindInternal.DefaultMessage(),
			wantGinError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/context", nil)

			got := Resolve(c, tc.err)
			if got == nil {
				t.Fatal("Resolve() = nil, want non-nil")
			}
			if got.HTTPStatus != tc.wantStatus || got.Code != tc.wantCode || got.Description != tc.wantMessage {
				t.Fatalf("Resolve() = (%d, %q, %q), want (%d, %q, %q)",
					got.HTTPStatus, got.Code, got.Description,
					tc.wantStatus, tc.wantCode, tc.wantMessage)
			}
			if strings.Contains(got.Description, "redis") || strings.Contains(got.Description, "hermes") || strings.Contains(got.Description, "secret") {
				t.Fatalf("Resolve() leaked internal detail: %q", got.Description)
			}
			if (len(c.Errors) > 0) != tc.wantGinError {
				t.Fatalf("len(c.Errors) = %d, wantGinError = %v", len(c.Errors), tc.wantGinError)
			}
		})
	}
}

func TestIsMatchesAuthErrorCode(t *testing.T) {
	if Is(nil, CodeInvalidClient) {
		t.Fatal("Is(nil) = true, want false")
	}
	if !Is(NewInvalidClient("bad"), CodeInvalidClient) {
		t.Fatal("Is(NewInvalidClient) = false, want true")
	}
	if Is(stderrors.New("plain"), CodeInvalidClient) {
		t.Fatal("Is(plain error) = true, want false")
	}
}
