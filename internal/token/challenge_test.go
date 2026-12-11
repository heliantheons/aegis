package token

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	pkgtoken "github.com/heliantheons/aegis-go/service"
	"github.com/heliantheons/aegis-go/utilities/key"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/internal/cache"
)

type memoryChallengeTokenStore struct {
	mu   sync.Mutex
	jtis map[string]time.Duration
}

func newMemoryChallengeTokenStore() *memoryChallengeTokenStore {
	return &memoryChallengeTokenStore{jtis: make(map[string]time.Duration)}
}

func (s *memoryChallengeTokenStore) SaveChallengeToken(_ context.Context, jti string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jtis[jti] = ttl
	return nil
}

func (s *memoryChallengeTokenStore) ConsumeChallengeToken(_ context.Context, jti string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.jtis[jti]; !ok {
		return cache.ErrChallengeTokenNotFound
	}
	delete(s.jtis, jti)
	return nil
}

func (s *memoryChallengeTokenStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.jtis)
}

func TestChallengeTokenPersistsAndConsumesJTI(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider := func(material []byte) key.Provider {
		return key.SingleOf(func(context.Context, string) ([]byte, error) { return material, nil })
	}

	store := newMemoryChallengeTokenStore()
	svc := &Service{
		issuer:               "https://aegis.example/api",
		challengeTokens:      store,
		domainSignProvider:   provider(privateKey),
		domainVerifyProvider: provider(publicKey),
		domainSigners:        make(map[string]*Signer),
		serviceEncryptors:    make(map[string]*Encryptor),
		domainDecryptors:     make(map[string]*pkgtoken.Decryptor),
	}

	ct := NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(NewChallengeTokenBuilder().
			Subject("alice@example.com").
			Type("reset_password"))

	raw, err := svc.Issue(context.Background(), ct)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("stored jti count = %d, want 1", store.count())
	}

	parsed, err := tokendef.UnsafeParse(raw)
	if err != nil {
		t.Fatalf("UnsafeParse() error = %v", err)
	}
	jti, err := parsed.GetJti()
	if err != nil || jti == "" {
		t.Fatalf("issued challenge token missing jti: %v", err)
	}

	verified, err := svc.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("first Verify() error = %v", err)
	}
	verifiedCT, ok := verified.(*ChallengeToken)
	if !ok {
		t.Fatalf("Verify() returned %T, want *ChallengeToken", verified)
	}
	if verifiedCT.Subject() != "alice@example.com" || verifiedCT.GetType() != "reset_password" {
		t.Fatalf("verified challenge token = (%q, %q), want (alice@example.com, reset_password)", verifiedCT.Subject(), verifiedCT.GetType())
	}
	if store.count() != 0 {
		t.Fatalf("stored jti count after verify = %d, want 0", store.count())
	}

	// 重放同一 ChallengeToken 必须被拒绝
	if _, err := svc.Verify(context.Background(), raw); !errors.Is(err, cache.ErrChallengeTokenNotFound) {
		t.Fatalf("replayed Verify() error = %v, want %v", err, cache.ErrChallengeTokenNotFound)
	}

	// 未在 store 登记的合法签名 ChallengeToken 也必须被拒绝
	unrecorded := NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(NewChallengeTokenBuilder().
			Subject("alice@example.com").
			Type("reset_password"))
	pasetoToken, err := tokendef.Build(unrecorded)
	if err != nil {
		t.Fatal(err)
	}
	signedUnrecorded, err := NewSigner(provider(privateKey), "piris").Sign(context.Background(), pasetoToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(context.Background(), signedUnrecorded); !errors.Is(err, cache.ErrChallengeTokenNotFound) {
		t.Fatalf("unrecorded Verify() error = %v, want %v", err, cache.ErrChallengeTokenNotFound)
	}
}
