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
	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/cache"
	pkgredis "github.com/heliantheons/common/redis"
)

type memoryTokenRedis struct {
	pkgredis.Client
	mu     sync.Mutex
	values map[string]any
}

func newMemoryTokenRedis() *memoryTokenRedis {
	return &memoryTokenRedis{values: make(map[string]any)}
}

func (r *memoryTokenRedis) Set(_ context.Context, key string, value any, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values[key] = value
	return nil
}

func (r *memoryTokenRedis) Eval(_ context.Context, _ string, keys []string, _ ...any) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	val, ok := r.values[keys[0]]
	if !ok {
		return nil, pkgredis.ErrNil
	}
	delete(r.values, keys[0])
	return val, nil
}

func (r *memoryTokenRedis) has(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.values[key]
	return ok
}

func (r *memoryTokenRedis) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.values)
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

	redisStub := newMemoryTokenRedis()
	cacheManager := cache.NewManager(nil, redisStub)
	t.Cleanup(cacheManager.Close)

	svc := &Service{
		issuer:               "https://aegis.example/api",
		cache:                cacheManager,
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
			Type("reset_password").
			Channel(tokendef.ChannelTypeEmailOTP))

	raw, err := svc.Issue(context.Background(), ct)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	parsed, err := tokendef.UnsafeParse(raw)
	if err != nil {
		t.Fatalf("UnsafeParse() error = %v", err)
	}
	jti, err := parsed.GetJti()
	if err != nil || jti == "" {
		t.Fatalf("issued challenge token missing jti: %v", err)
	}
	wantKey := config.GetCacheKeyPrefix("challenge_token") + jti
	if redisStub.count() != 1 || !redisStub.has(wantKey) {
		t.Fatalf("stored keys count=%d has(%q)=%v, want 1 entry keyed by jti", redisStub.count(), wantKey, redisStub.has(wantKey))
	}

	verified, err := svc.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("first Verify() error = %v", err)
	}
	verifiedCT, ok := verified.(*ChallengeToken)
	if !ok {
		t.Fatalf("Verify() returned %T, want *ChallengeToken", verified)
	}
	if verifiedCT.Subject() != "alice@example.com" || verifiedCT.GetType() != "reset_password" || verifiedCT.Channel() != tokendef.ChannelTypeEmailOTP {
		t.Fatalf("verified challenge token = (%q, %q, %q), want (alice@example.com, reset_password, email-code)", verifiedCT.Subject(), verifiedCT.GetType(), verifiedCT.Channel())
	}
	if redisStub.count() != 0 {
		t.Fatalf("stored jti count after verify = %d, want 0", redisStub.count())
	}

	// 重放同一 ChallengeToken 必须被拒绝
	if _, err := svc.Verify(context.Background(), raw); !errors.Is(err, cache.ErrNotFound) {
		t.Fatalf("replayed Verify() error = %v, want %v", err, cache.ErrNotFound)
	}

	// 未在缓存登记的合法签名 ChallengeToken 也必须被拒绝
	unrecorded := NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(NewChallengeTokenBuilder().
			Subject("alice@example.com").
			Type("reset_password").
			Channel(tokendef.ChannelTypeEmailOTP))
	pasetoToken, err := tokendef.Build(unrecorded)
	if err != nil {
		t.Fatal(err)
	}
	signedUnrecorded, err := NewSigner(provider(privateKey), "piris").Sign(context.Background(), pasetoToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(context.Background(), signedUnrecorded); !errors.Is(err, cache.ErrNotFound) {
		t.Fatalf("unrecorded Verify() error = %v, want %v", err, cache.ErrNotFound)
	}
}
