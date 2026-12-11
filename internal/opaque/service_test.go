package opaque

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	bytemare "github.com/bytemare/opaque"

	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/models"
)

type memoryCredStore struct {
	mu    sync.Mutex
	creds map[string]*models.UserCredential // credential_id -> cred
}

func newMemoryCredStore() *memoryCredStore {
	return &memoryCredStore{creds: make(map[string]*models.UserCredential)}
}

func (s *memoryCredStore) ListUserCredentialsByType(_ context.Context, openid, credType string) ([]models.UserCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []models.UserCredential
	for _, c := range s.creds {
		if c.OpenID == openid && c.Type == credType {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (s *memoryCredStore) CreateCredential(_ context.Context, cred *models.UserCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *cred
	s.creds[*cred.CredentialID] = &copied
	return nil
}

func (s *memoryCredStore) PatchCredential(_ context.Context, credentialID string, updates map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[credentialID]
	if !ok {
		return errors.New("not found")
	}
	if secret, ok := updates["secret"].(string); ok {
		c.Secret = secret
	}
	if enabled, ok := updates["enabled"].(bool); ok {
		c.Enabled = enabled
	}
	if ts, ok := updates["last_used_at"].(time.Time); ok {
		c.LastUsedAt = &ts
	}
	return nil
}

type memorySessionStore struct {
	mu     sync.Mutex
	regs   map[string]*cache.OPAQUERegistrationSession
	logins map[string]*cache.OPAQUELoginSession
}

func newMemorySessionStore() *memorySessionStore {
	return &memorySessionStore{
		regs:   make(map[string]*cache.OPAQUERegistrationSession),
		logins: make(map[string]*cache.OPAQUELoginSession),
	}
}

func (s *memorySessionStore) SaveOPAQUERegistrationSession(_ context.Context, uid string, session *cache.OPAQUERegistrationSession, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *session
	s.regs[uid] = &copied
	return nil
}

func (s *memorySessionStore) ConsumeOPAQUERegistrationSession(_ context.Context, uid string) (*cache.OPAQUERegistrationSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.regs[uid]
	if !ok {
		return nil, cache.ErrOPAQUESessionNotFound
	}
	delete(s.regs, uid)
	return session, nil
}

func (s *memorySessionStore) SaveOPAQUELoginSession(_ context.Context, session *cache.OPAQUELoginSession, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *session
	s.logins[session.FlowID] = &copied
	return nil
}

func (s *memorySessionStore) ConsumeOPAQUELoginSession(_ context.Context, flowID string) (*cache.OPAQUELoginSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.logins[flowID]
	if !ok {
		return nil, cache.ErrOPAQUESessionNotFound
	}
	delete(s.logins, flowID)
	return session, nil
}

func testSeed() []byte {
	seed := make([]byte, 48)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return seed
}

func TestOPAQUERegistrationAndLoginEndToEnd(t *testing.T) {
	t.Parallel()

	creds := newMemoryCredStore()
	sessions := newMemorySessionStore()
	svc, err := NewServiceFromSeed(testSeed(), creds, sessions)
	if err != nil {
		t.Fatalf("NewServiceFromSeed() error = %v", err)
	}

	ctx := context.Background()
	openid := "user-1"
	password := []byte("CorrectHorseBatteryStaple!2026")

	hasPwd, err := svc.HasPassword(ctx, openid)
	if err != nil || hasPwd {
		t.Fatalf("HasPassword() before registration = (%v, %v), want (false, nil)", hasPwd, err)
	}

	// 1. OPAQUE Registration
	client, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	regReq, err := client.RegistrationInit(password)
	if err != nil {
		t.Fatal(err)
	}
	uid, regRespB64, err := svc.BeginRegistration(ctx, openid, base64.RawURLEncoding.EncodeToString(regReq.Serialize()))
	if err != nil {
		t.Fatalf("BeginRegistration() error = %v", err)
	}
	regRespBytes, err := base64.RawURLEncoding.DecodeString(regRespB64)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := client.Deserialize.RegistrationResponse(regRespBytes)
	if err != nil {
		t.Fatal(err)
	}
	ksfOptions := &bytemare.ClientOptions{
		KSFSalt: make([]byte, 16), KSFLength: 64, KSFParameters: []uint64{3, 65536, 4},
	}
	regRecord, _, err := client.RegistrationFinalize(regResp, nil, []byte(ServerIdentity), ksfOptions)
	if err != nil {
		t.Fatal(err)
	}

	finishedOpenID, err := svc.FinishRegistration(ctx, uid, base64.RawURLEncoding.EncodeToString(regRecord.Serialize()))
	if err != nil {
		t.Fatalf("FinishRegistration() error = %v", err)
	}
	if finishedOpenID != openid {
		t.Fatalf("FinishRegistration() openid = %q, want %q", finishedOpenID, openid)
	}

	// Replaying FinishRegistration with same uid must fail
	if _, err := svc.FinishRegistration(ctx, uid, base64.RawURLEncoding.EncodeToString(regRecord.Serialize())); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("replayed FinishRegistration() error = %v, want %v", err, ErrSessionNotFound)
	}

	hasPwd, err = svc.HasPassword(ctx, openid)
	if err != nil || !hasPwd {
		t.Fatalf("HasPassword() after registration = (%v, %v), want (true, nil)", hasPwd, err)
	}

	// 2. OPAQUE Login (correct password)
	const email = "Alice@Example.COM"
	subject := &LoginSubject{
		OpenID:   openid,
		TOpenID:  "staff-1",
		Nickname: "Alice",
		Email:    email,
		Active:   true,
	}
	loginClient, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	ke1, err := loginClient.GenerateKE1(password)
	if err != nil {
		t.Fatal(err)
	}
	ke2B64, err := svc.BeginLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(ke1.Serialize()), subject)
	if err != nil {
		t.Fatalf("BeginLogin() error = %v", err)
	}
	ke2Bytes, err := base64.RawURLEncoding.DecodeString(ke2B64)
	if err != nil {
		t.Fatal(err)
	}
	ke2, err := loginClient.Deserialize.KE2(ke2Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ke3, _, _, err := loginClient.GenerateKE3(ke2, nil, []byte(ServerIdentity), ksfOptions)
	if err != nil {
		t.Fatalf("client GenerateKE3() error = %v", err)
	}

	userInfo, err := svc.FinishLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(ke3.Serialize()))
	if err != nil {
		t.Fatalf("FinishLogin() error = %v", err)
	}
	if userInfo.TOpenID != "staff-1" || userInfo.Email != email {
		t.Fatalf("FinishLogin() userInfo = %#v", userInfo)
	}

	// Replaying FinishLogin on same flow must fail
	if _, err := svc.FinishLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(ke3.Serialize())); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replayed FinishLogin() error = %v, want %v", err, ErrInvalidCredentials)
	}

	// 2b. A second BeginLogin on the same flow overwrites the prior login state in place
	firstClient, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	firstKE1, err := firstClient.GenerateKE1(password)
	if err != nil {
		t.Fatal(err)
	}
	firstKE2B64, err := svc.BeginLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(firstKE1.Serialize()), subject)
	if err != nil {
		t.Fatalf("first BeginLogin() error = %v", err)
	}
	firstKE2Bytes, err := base64.RawURLEncoding.DecodeString(firstKE2B64)
	if err != nil {
		t.Fatal(err)
	}
	firstKE2, err := firstClient.Deserialize.KE2(firstKE2Bytes)
	if err != nil {
		t.Fatal(err)
	}
	firstKE3, _, _, err := firstClient.GenerateKE3(firstKE2, nil, []byte(ServerIdentity), ksfOptions)
	if err != nil {
		t.Fatal(err)
	}

	secondClient, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	secondKE1, err := secondClient.GenerateKE1(password)
	if err != nil {
		t.Fatal(err)
	}
	secondKE2B64, err := svc.BeginLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(secondKE1.Serialize()), subject)
	if err != nil {
		t.Fatalf("second BeginLogin() error = %v", err)
	}
	if len(sessions.logins) != 1 {
		t.Fatalf("pending login sessions for same flow = %d, want 1", len(sessions.logins))
	}
	secondKE2Bytes, err := base64.RawURLEncoding.DecodeString(secondKE2B64)
	if err != nil {
		t.Fatal(err)
	}
	secondKE2, err := secondClient.Deserialize.KE2(secondKE2Bytes)
	if err != nil {
		t.Fatal(err)
	}
	secondKE3, _, _, err := secondClient.GenerateKE3(secondKE2, nil, []byte(ServerIdentity), ksfOptions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(secondKE3.Serialize())); err != nil {
		t.Fatalf("latest FinishLogin after overwrite error = %v", err)
	}
	if _, err := svc.BeginLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(secondKE1.Serialize()), subject); err != nil {
		t.Fatalf("re-initiate BeginLogin() error = %v", err)
	}
	if _, err := svc.FinishLogin(ctx, "flow-1", "staff", email, base64.RawURLEncoding.EncodeToString(firstKE3.Serialize())); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("stale KE3 after overwrite error = %v, want %v", err, ErrInvalidCredentials)
	}

	// 3. Anti-enumeration fake KE2 for unknown user must succeed on BeginLogin and fail on FinishLogin
	fakeClient, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakeKE1, err := fakeClient.GenerateKE1([]byte("any-password"))
	if err != nil {
		t.Fatal(err)
	}
	fakeKE2B64, err := svc.BeginLogin(ctx, "flow-1", "staff", "nobody@example.com", base64.RawURLEncoding.EncodeToString(fakeKE1.Serialize()), nil)
	if err != nil {
		t.Fatalf("BeginLogin(unknown user) error = %v, want fake KE2", err)
	}
	if fakeKE2B64 == "" {
		t.Fatalf("BeginLogin(unknown user) returned empty ke2")
	}
	if _, err := svc.FinishLogin(ctx, "flow-1", "staff", "nobody@example.com", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("FinishLogin(fake session) error = %v, want %v", err, ErrInvalidCredentials)
	}
}
