package idp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"time"
)

const oauthRandomBytes = 32

// OAuthTransaction binds one upstream OAuth authorization request to an AuthFlow.
// State and CodeVerifier are server-only, short-lived, and consumed atomically.
type OAuthTransaction struct {
	FlowID        string    `json:"flow_id"`
	Connection    string    `json:"connection"`
	RedirectURI   string    `json:"redirect_uri"`
	State         string    `json:"state"`
	CodeVerifier  string    `json:"code_verifier"`
	CodeChallenge string    `json:"code_challenge"`
	CreatedAt     time.Time `json:"created_at"`
}

// OAuthLoginContext carries server-side PKCE material into a Provider during callback completion.
type OAuthLoginContext struct {
	RedirectURI  string
	CodeVerifier string
}

// NewOAuthTransaction creates state and an S256 PKCE pair for one upstream authorization request.
func NewOAuthTransaction(flowID, connection, redirectURI string) (*OAuthTransaction, error) {
	if flowID == "" || connection == "" || redirectURI == "" {
		return nil, errors.New("oauth transaction context is incomplete")
	}
	u, err := url.ParseRequestURI(redirectURI)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("oauth redirect URI must be an absolute HTTPS URL")
	}

	state, err := randomBase64URL(oauthRandomBytes)
	if err != nil {
		return nil, err
	}
	verifier, err := randomBase64URL(oauthRandomBytes)
	if err != nil {
		return nil, err
	}

	return &OAuthTransaction{
		FlowID:        flowID,
		Connection:    connection,
		RedirectURI:   redirectURI,
		State:         state,
		CodeVerifier:  verifier,
		CodeChallenge: S256Challenge(verifier),
		CreatedAt:     time.Now().UTC(),
	}, nil
}

// S256Challenge derives the RFC 7636 S256 challenge for a verifier.
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomBase64URL(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// IsOAuthRedirectConnection reports whether a connection uses an upstream browser redirect.
// The connection name is the discriminator; no transport-level mode field is involved.
func IsOAuthRedirectConnection(connection string) bool {
	return connection == TypeGoogle || connection == TypeGithub
}

// OAuthLoginContextFromParams finds callback-only OAuth material appended by IDPAuthenticator.
func OAuthLoginContextFromParams(params []any) *OAuthLoginContext {
	for i := len(params) - 1; i >= 0; i-- {
		if value, ok := params[i].(*OAuthLoginContext); ok {
			return value
		}
	}
	return nil
}

// ValidateOAuthAuthorizationURL prevents a provider implementation or future
// configuration change from turning a redirect response into an open redirect.
// Upstream hosts are deliberately fixed per connection.
func ValidateOAuthAuthorizationURL(connection, rawURL string, transaction *OAuthTransaction) error {
	if transaction == nil {
		return errors.New("oauth transaction is missing")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid oauth authorization URL")
	}

	if err := validateOAuthProviderEndpoint(connection, u); err != nil {
		return err
	}

	query := u.Query()
	if !oauthAuthorizationQueryMatches(query, transaction) {
		return errors.New("oauth authorization URL does not match transaction")
	}
	return nil
}

func validateOAuthProviderEndpoint(connection string, u *url.URL) error {
	switch connection {
	case TypeGoogle:
		if u.Host != "accounts.google.com" || u.Path != "/o/oauth2/v2/auth" {
			return errors.New("unexpected google authorization endpoint")
		}
	case TypeGithub:
		if u.Host != "github.com" || u.Path != "/login/oauth/authorize" {
			return errors.New("unexpected github authorization endpoint")
		}
	default:
		return errors.New("unsupported oauth connection")
	}
	return nil
}

func oauthAuthorizationQueryMatches(query url.Values, transaction *OAuthTransaction) bool {
	return query.Get("state") == transaction.State &&
		query.Get("redirect_uri") == transaction.RedirectURI &&
		query.Get("code_challenge") == transaction.CodeChallenge &&
		query.Get("code_challenge_method") == "S256" &&
		query.Get("response_type") == "code" &&
		query.Get("client_id") != ""
}
