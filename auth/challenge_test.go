package auth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-json-experiment/json"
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
				"type":         "mfa:verify",
				"channel_type": "wxmp",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects empty channel for email-code",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "mfa:verify",
				"channel_type": "email-code",
			},
			status: http.StatusBadRequest,
		},
		{
			name: "rejects unauthenticated totp without authorization header",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "reset_password",
				"channel_type": "totp",
			},
			status: http.StatusUnauthorized,
		},
		{
			name: "rejects client-supplied channel for totp",
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "reset_password",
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
			name: "rejects malformed bearer header for totp",
			headers: map[string]string{
				"Authorization": "NotBearer token",
			},
			body: map[string]any{
				"client_id":    "piris",
				"audience":     "iris",
				"type":         "reset_password",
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
