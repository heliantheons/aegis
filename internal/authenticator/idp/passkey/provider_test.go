package passkey

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/types"
)

type stubCeremonyService struct {
	rpID             string
	ceremonies       map[string]*protocol.CredentialAssertion
	initCalls        int
	lastInitID       string
	lastVerifyID     string
	lastVerifyBody   string
	verifyUserID     string
	verifyCred       *gowebauthn.Credential
	verifyErr        error
	patchedCredID    string
	patchedSignCount uint32
}

func (s *stubCeremonyService) GetRPID() string { return s.rpID }

func (s *stubCeremonyService) InitializeDiscoverableAuthenticationCeremony(_ context.Context, ceremonyID string, _ time.Duration) (*protocol.CredentialAssertion, error) {
	s.initCalls++
	s.lastInitID = ceremonyID
	if s.ceremonies == nil {
		s.ceremonies = make(map[string]*protocol.CredentialAssertion)
	}
	opts := &protocol.CredentialAssertion{
		Response: protocol.PublicKeyCredentialRequestOptions{
			RelyingPartyID: s.rpID,
		},
	}
	s.ceremonies[ceremonyID] = opts
	return opts, nil
}

func (s *stubCeremonyService) VerifyAuthentication(_ context.Context, ceremonyID string, assertionBody []byte) (string, *gowebauthn.Credential, error) {
	s.lastVerifyID = ceremonyID
	s.lastVerifyBody = string(assertionBody)
	if s.verifyErr != nil {
		return "", nil, s.verifyErr
	}
	if _, ok := s.ceremonies[ceremonyID]; !ok {
		return "", nil, errors.New("webauthn ceremony not found")
	}
	delete(s.ceremonies, ceremonyID)
	return s.verifyUserID, s.verifyCred, nil
}

func (s *stubCeremonyService) PatchCredentialSignCount(_ context.Context, credentialID string, signCount uint32) error {
	s.patchedCredID = credentialID
	s.patchedSignCount = signCount
	return nil
}

func TestPasskeyInitiateAndLoginUseFlowSingleSlot(t *testing.T) {
	t.Parallel()

	svc := &stubCeremonyService{
		rpID:         "aegis.example",
		verifyUserID: "user-1",
		verifyCred: &gowebauthn.Credential{
			ID: []byte("cred-1"),
			Authenticator: gowebauthn.Authenticator{
				SignCount: 7,
			},
		},
	}
	provider := &Provider{webauthnSvc: svc}
	flow := types.NewAuthFlow(&types.AuthRequest{}, time.Minute, time.Hour)

	if _, err := provider.Initiate(t.Context(), nil, ""); err == nil {
		t.Fatal("Initiate(nil) error = nil, want error")
	}

	firstResp, err := provider.Initiate(t.Context(), &idp.InitiateContext{Flow: flow}, "")
	if err != nil {
		t.Fatalf("first Initiate() error = %v", err)
	}
	if firstResp.Location != "" || firstResp.Options == nil {
		t.Fatalf("first Initiate() resp = %+v, want options only", firstResp)
	}

	secondResp, err := provider.Initiate(t.Context(), &idp.InitiateContext{Flow: flow}, "")
	if err != nil {
		t.Fatalf("second Initiate() error = %v", err)
	}
	if secondResp.Options == nil || len(svc.ceremonies) != 1 || svc.lastInitID != "flow:"+flow.ID {
		t.Fatalf("ceremonies = %d lastInitID = %q, want 1 single-slot entry for flow:%s", len(svc.ceremonies), svc.lastInitID, flow.ID)
	}

	if _, err := provider.Login(t.Context(), `{"id":"cred-1"}`); err == nil {
		t.Fatal("Login() without LoginContext error = nil, want error")
	}

	if _, err := provider.Login(t.Context(), `{"id":"cred-1"}`, &idp.LoginContext{FlowID: "other-flow"}); err == nil {
		t.Fatal("Login() with foreign flow error = nil, want error")
	}

	info, err := provider.Login(t.Context(), `{"id":"cred-1"}`, &idp.LoginContext{FlowID: flow.ID})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if info.TOpenID != "user-1" || svc.lastVerifyID != "flow:"+flow.ID || svc.lastVerifyBody != `{"id":"cred-1"}` {
		t.Fatalf("Login() info=%+v verifyID=%q body=%q", info, svc.lastVerifyID, svc.lastVerifyBody)
	}
	wantCredID := base64.RawURLEncoding.EncodeToString([]byte("cred-1"))
	if svc.patchedCredID != wantCredID || svc.patchedSignCount != 7 {
		t.Fatalf("PatchCredentialSignCount = (%q, %d), want (%q, 7)", svc.patchedCredID, svc.patchedSignCount, wantCredID)
	}
}
