package opaque

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	bytemare "github.com/bytemare/opaque"

	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/models"
)

func newBoundLogin(t *testing.T) (*Service, *memorySessionStore, string) {
	t.Helper()
	store := newMemorySessionStore()
	svc, err := NewServiceFromSeed(testSeed(), newMemoryCredStore(), store)
	if err != nil {
		t.Fatal(err)
	}
	client, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A server-only expected MAC is sufficient to exercise the final binding check;
	// full cryptographic registration/login is covered by the round-trip test.
	mac := bytes.Repeat([]byte{0x42}, 64)
	session := &cache.OPAQUELoginSession{
		FlowID: "flow-1", Connection: "staff", Principal: "alice@example.com",
		OpenID: "user-1", TOpenID: "staff-1",
	}
	session.ExpectedClientMAC, err = svc.sealClientMAC(session, mac)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(session.ExpectedClientMAC, mac) || bytes.Contains(session.ExpectedClientMAC, mac) {
		t.Fatal("expected MAC is stored as plaintext")
	}
	if err := store.SaveOPAQUELoginSession(t.Context(), session, LoginSessionTTL); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Deserialize.KE3(mac); err != nil {
		t.Fatal(err)
	}
	return svc, store, base64.RawURLEncoding.EncodeToString(mac)
}

func TestLoginFlowBindingDoesNotConsumeForeignSession(t *testing.T) {
	t.Parallel()
	svc, _, ke3 := newBoundLogin(t)
	if _, err := svc.FinishLogin(t.Context(), "other-flow", "staff", "alice@example.com", ke3); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("foreign flow error=%v, want invalid credentials", err)
	}
	u, err := svc.FinishLogin(t.Context(), "flow-1", "staff", "alice@example.com", ke3)
	if err != nil || u.TOpenID != "staff-1" {
		t.Fatalf("legitimate flow failed after foreign attempt: %v", err)
	}
	if _, err := svc.FinishLogin(t.Context(), "flow-1", "staff", "alice@example.com", ke3); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replayed login error=%v", err)
	}
}

func TestLoginRejectsMismatchedPrincipalConnectionAndMAC(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, connection, principal, proof string }{
		{"principal", "staff", "bob@example.com", ""},
		{"principal case", "staff", "Alice@example.com", ""},
		{"connection", "user", "alice@example.com", ""},
		{"wrong mac", "staff", "alice@example.com", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x24}, 64))},
		{"malformed proof", "staff", "alice@example.com", "invalid!"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			svc, _, ke3 := newBoundLogin(t)
			if tt.proof != "" {
				ke3 = tt.proof
			}
			if _, err := svc.FinishLogin(t.Context(), "flow-1", tt.connection, tt.principal, ke3); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("mismatched %s error=%v", tt.name, err)
			}
		})
	}
}

func TestSessionStateTamperingIsNotAUserPasswordFailure(t *testing.T) {
	t.Parallel()
	svc, store, ke3 := newBoundLogin(t)
	store.logins["flow-1"].OpenID = "other-user"
	_, err := svc.FinishLogin(t.Context(), "flow-1", "staff", "alice@example.com", ke3)
	if err == nil || errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("tampered server state error=%v, want system failure", err)
	}
}

type unavailableSessionStore struct{ *memorySessionStore }

func (*unavailableSessionStore) ConsumeOPAQUELoginSession(context.Context, string) (*cache.OPAQUELoginSession, error) {
	return nil, context.DeadlineExceeded
}

func TestLoginStoreOutageRetainsSystemError(t *testing.T) {
	t.Parallel()
	svc, err := NewServiceFromSeed(testSeed(), newMemoryCredStore(), &unavailableSessionStore{newMemorySessionStore()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.FinishLogin(t.Context(), "flow-1", "staff", "alice@example.com", "")
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("store outage became invalid credentials: %v", err)
	}
}

type unavailableCredentialStore struct {
	*memoryCredStore
	createCalls int
}

func (*unavailableCredentialStore) ListUserCredentialsByType(context.Context, string, string) ([]models.UserCredential, error) {
	return nil, context.DeadlineExceeded
}

func (s *unavailableCredentialStore) CreateCredential(context.Context, *models.UserCredential) error {
	s.createCalls++
	return nil
}

func TestCredentialOutageDoesNotGenerateFakeRecordOrCreateCredential(t *testing.T) {
	t.Parallel()
	store := &unavailableCredentialStore{memoryCredStore: newMemoryCredStore()}
	svc, err := NewServiceFromSeed(testSeed(), store, newMemorySessionStore())
	if err != nil {
		t.Fatal(err)
	}
	client, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	ke1, err := client.GenerateKE1([]byte("test-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.BeginLogin(t.Context(), "flow-1", "staff", "alice@example.com", base64.RawURLEncoding.EncodeToString(ke1.Serialize()), &LoginSubject{OpenID: "user-1", Active: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("credential outage became fake record: %v", err)
	}
	err = svc.upsertPasswordCredential(t.Context(), "user-1", "record")
	if !errors.Is(err, context.DeadlineExceeded) || store.createCalls != 0 {
		t.Fatalf("lookup outage triggered credential creation: %v, calls=%d", err, store.createCalls)
	}
}

func TestCorruptPasswordRecordIsSystemErrorAndHasPasswordFalse(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		secret    string
		errSubstr string
	}{
		{"wrong suite", `{"suite":"wrong-suite","record":"invalid"}`, "suite"},
		{"invalid json", `not-json`, "decode"},
		{"invalid record", `{"suite":"` + Suite + `","record":"invalid-record"}`, "deserialize"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newMemoryCredStore()
			store.creds["password:user-1"] = &models.UserCredential{
				OpenID: "user-1", Type: "password", Enabled: true,
				Secret: tt.secret,
			}
			svc, err := NewServiceFromSeed(testSeed(), store, newMemorySessionStore())
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = svc.loadPasswordRecord(t.Context(), "user-1")
			if err == nil || !strings.Contains(err.Error(), tt.errSubstr) {
				t.Fatalf("corrupt stored record silently ignored: %v", err)
			}
			hasPwd, err := svc.HasPassword(t.Context(), "user-1")
			if err != nil || hasPwd {
				t.Fatalf("HasPassword(%s) = (%v, %v), want (false, nil)", tt.name, hasPwd, err)
			}
		})
	}
}

func TestFakeRecordsRejectKE3AndHaveSameWireLength(t *testing.T) {
	t.Parallel()
	svc, err := NewServiceFromSeed(testSeed(), newMemoryCredStore(), newMemorySessionStore())
	if err != nil {
		t.Fatal(err)
	}
	client, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	ke1, err := client.GenerateKE1([]byte("test-password"))
	if err != nil {
		t.Fatal(err)
	}
	ke2, err := svc.BeginLogin(t.Context(), "flow-1", "staff", "unknown@example.com", base64.RawURLEncoding.EncodeToString(ke1.Serialize()), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(ke2)
	if err != nil || len(raw) != 320 {
		t.Fatalf("fake KE2 length=%d, error=%v", len(raw), err)
	}
	if _, err := svc.FinishLogin(t.Context(), "flow-1", "staff", "unknown@example.com", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("fake login error=%v", err)
	}
}

func TestSessionMACProtectionUsesSharedSeedAcrossReplicas(t *testing.T) {
	t.Parallel()
	svc, store, ke3 := newBoundLogin(t)
	replica, err := NewServiceFromSeed(testSeed(), svc.creds, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replica.FinishLogin(t.Context(), "flow-1", "staff", "alice@example.com", ke3); err != nil {
		t.Fatalf("same-seed replica could not verify sealed state: %v", err)
	}
}
