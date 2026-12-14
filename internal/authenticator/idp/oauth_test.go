package idp

import (
	"net/url"
	"testing"
)

func TestNewOAuthTransaction(t *testing.T) {
	t.Parallel()

	tx, err := NewOAuthTransaction("flow-1", TypeGoogle, "https://aegis.example/google/callback")
	if err != nil {
		t.Fatalf("NewOAuthTransaction() error = %v", err)
	}

	if tx.FlowID != "flow-1" {
		t.Errorf("FlowID = %q, want %q", tx.FlowID, "flow-1")
	}
	if tx.Connection != TypeGoogle {
		t.Errorf("Connection = %q, want %q", tx.Connection, TypeGoogle)
	}
	if tx.RedirectURI != "https://aegis.example/google/callback" {
		t.Errorf("RedirectURI = %q", tx.RedirectURI)
	}
	if len(tx.State) != 43 {
		t.Errorf("state length = %d, want 43", len(tx.State))
	}
	if len(tx.CodeVerifier) != 43 {
		t.Errorf("code verifier length = %d, want 43", len(tx.CodeVerifier))
	}
	if got := S256Challenge(tx.CodeVerifier); got != tx.CodeChallenge {
		t.Errorf("code challenge = %q, want %q", tx.CodeChallenge, got)
	}
}

func TestNewOAuthTransactionRequiresContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		flowID      string
		connection  string
		redirectURI string
	}{
		{name: "missing flow", connection: TypeGoogle, redirectURI: "https://aegis.example/google/callback"},
		{name: "missing connection", flowID: "flow-1", redirectURI: "https://aegis.example/google/callback"},
		{name: "missing redirect uri", flowID: "flow-1", connection: TypeGoogle},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewOAuthTransaction(tt.flowID, tt.connection, tt.redirectURI); err == nil {
				t.Fatal("NewOAuthTransaction() error = nil, want error")
			}
		})
	}
}

func TestValidateOAuthAuthorizationURL(t *testing.T) {
	t.Parallel()

	tx := &OAuthTransaction{
		RedirectURI:   "https://aegis.heliannuuthus.com/google/callback",
		State:         "state-value",
		CodeChallenge: "challenge-value",
	}
	query := url.Values{
		"client_id":             {"client-id"},
		"redirect_uri":          {tx.RedirectURI},
		"response_type":         {"code"},
		"state":                 {tx.State},
		"code_challenge":        {tx.CodeChallenge},
		"code_challenge_method": {"S256"},
	}

	tests := []struct {
		name       string
		connection string
		rawURL     string
		wantErr    bool
	}{
		{
			name:       "google transaction",
			connection: TypeGoogle,
			rawURL:     "https://accounts.google.com/o/oauth2/v2/auth?" + query.Encode(),
		},
		{
			name:       "github transaction",
			connection: TypeGithub,
			rawURL:     "https://github.com/login/oauth/authorize?" + query.Encode(),
		},
		{
			name:       "lookalike host",
			connection: TypeGoogle,
			rawURL:     "https://accounts.google.com.evil.example/o/oauth2/v2/auth?" + query.Encode(),
			wantErr:    true,
		},
		{
			name:       "mismatched state",
			connection: TypeGoogle,
			rawURL:     "https://accounts.google.com/o/oauth2/v2/auth?" + withQueryValue(query, "state", "other").Encode(),
			wantErr:    true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateOAuthAuthorizationURL(test.connection, test.rawURL, tx)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateOAuthAuthorizationURL() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func withQueryValue(values url.Values, key, value string) url.Values {
	clone := url.Values{}
	for queryKey, queryValues := range values {
		clone[queryKey] = append([]string(nil), queryValues...)
	}
	clone.Set(key, value)
	return clone
}
