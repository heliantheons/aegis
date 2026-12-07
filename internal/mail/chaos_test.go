package mail

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/internal/authenticator/factor"
)

type stubTokenIssuer struct {
	issuer    string
	signed    string
	err       error
	lastToken tokendef.Token
}

func (s *stubTokenIssuer) GetIssuer() string { return s.issuer }
func (s *stubTokenIssuer) Issue(_ context.Context, t tokendef.Token) (string, error) {
	s.lastToken = t
	if s.err != nil {
		return "", s.err
	}
	return s.signed, nil
}

func TestChaosSenderSendCode(t *testing.T) {
	var (
		gotAuth        string
		gotIdempotency string
		gotPath        string
		gotBody        map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotIdempotency = r.Header.Get("Idempotency-Key")
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		if _, err := w.Write([]byte(`{"ok":true,"delivery_id":"deliv-1"}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer srv.Close()

	issuer := &stubTokenIssuer{issuer: "https://aegis.example/api", signed: "v4.public.fake-sat"}
	sender, err := NewChaosSender(ChaosSenderConfig{
		Endpoint:    srv.URL + "/",
		Audience:    "chaos",
		ClientID:    "atlas",
		TokenIssuer: issuer,
	})
	if err != nil {
		t.Fatalf("NewChaosSender() error = %v", err)
	}

	expiresAt := time.Date(2026, 12, 4, 16, 30, 0, 0, time.UTC)
	err = sender.SendCode(t.Context(), factor.SendCodeRequest{
		ChallengeID: "ch-123",
		Email:       "user@example.com",
		Code:        "654321",
		Scene:       "otp_login",
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		t.Fatalf("SendCode() error = %v", err)
	}

	if gotPath != "/api/mail" {
		t.Fatalf("path = %q, want /api/mail", gotPath)
	}
	if gotAuth != "Bearer v4.public.fake-sat" {
		t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
	}
	if gotIdempotency != "ch-123" {
		t.Fatalf("Idempotency-Key = %q, want ch-123", gotIdempotency)
	}
	if gotBody["to"] != "user@example.com" || gotBody["template_id"] != "otp_login" {
		t.Fatalf("unexpected body: %#v", gotBody)
	}
	vars, ok := gotBody["variables"].(map[string]any)
	if !ok || vars["code"] != "654321" {
		t.Fatalf("unexpected variables: %#v", gotBody["variables"])
	}
	if gotBody["expires_at"] != "2026-12-04T16:30:00Z" {
		t.Fatalf("expires_at = %v, want RFC3339 UTC", gotBody["expires_at"])
	}
	if issuer.lastToken == nil || issuer.lastToken.Type() != tokendef.TokenTypeSAT {
		t.Fatalf("issued token = %#v, want ServiceAccessToken", issuer.lastToken)
	}
	if issuer.lastToken.Audience() != "chaos" || issuer.lastToken.ClientID() != "atlas" {
		t.Fatalf("SAT audience=%q client_id=%q, want chaos/atlas", issuer.lastToken.Audience(), issuer.lastToken.ClientID())
	}
}

func TestChaosSenderRejectsRedirectAndNon2xx(t *testing.T) {
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	issuer := &stubTokenIssuer{issuer: "https://aegis.example/api", signed: "v4.public.fake-sat"}
	sender, err := NewChaosSender(ChaosSenderConfig{
		Endpoint:    redirectSrv.URL,
		TokenIssuer: issuer,
	})
	if err != nil {
		t.Fatalf("NewChaosSender() error = %v", err)
	}
	if err := sender.SendCode(t.Context(), factor.SendCodeRequest{
		ChallengeID: "ch-redirect",
		Email:       "user@example.com",
		Code:        "999888",
		Scene:       "otp_login",
	}); err == nil {
		t.Fatal("expected error on redirect, got nil")
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		if _, err := w.Write([]byte(`{"error":{"code":"MAIL_TEMPLATE_NOT_FOUND"}}`)); err != nil {
			t.Errorf("write error response: %v", err)
		}
	}))
	defer errSrv.Close()

	sender2, err := NewChaosSender(ChaosSenderConfig{Endpoint: errSrv.URL, TokenIssuer: issuer})
	if err != nil {
		t.Fatalf("NewChaosSender() error = %v", err)
	}
	err = sender2.SendCode(t.Context(), factor.SendCodeRequest{
		ChallengeID: "ch-404",
		Email:       "user@example.com",
		Code:        "999888",
		Scene:       "otp_login",
	})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 error, got %v", err)
	}
	if strings.Contains(err.Error(), "999888") {
		t.Fatalf("error leaked OTP code: %v", err)
	}
}
