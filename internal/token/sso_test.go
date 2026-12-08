package token

import (
	"testing"
	"time"

	tokendef "github.com/heliantheons/aegis-go/utilities/token"
)

func TestSSOReservedIdentity(t *testing.T) {
	t.Parallel()

	if SSOClientID != "sso" || SSOIssuer != SSOClientID || SSOAudience != SSOClientID {
		t.Fatalf("SSO identity = (iss=%q, cli=%q, aud=%q), want (sso, sso, sso)", SSOIssuer, SSOClientID, SSOAudience)
	}
	token := tokendef.NewClaimsBuilder().
		Issuer(SSOIssuer).
		ClientID(SSOClientID).
		Audience(SSOAudience).
		ExpiresIn(time.Hour).
		Build(NewSSOTokenBuilder().Identity("platform", "open_123"))
	wire, err := tokendef.Build(token)
	if err != nil {
		t.Fatalf("Build(SSO) error = %v", err)
	}
	if got := tokendef.DetectType(wire); got != tokendef.TokenTypeSSO {
		t.Fatalf("DetectType(SSO) = %q, want %q", got, tokendef.TokenTypeSSO)
	}
	clientID, err := tokendef.GetClientID(wire)
	if err != nil || clientID != SSOClientID {
		t.Fatalf("GetClientID(SSO) = %q, %v; want sso, nil", clientID, err)
	}
}
