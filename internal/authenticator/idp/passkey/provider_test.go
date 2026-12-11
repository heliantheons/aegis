package passkey

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authenticator/webauthn"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	baseconfig "github.com/heliantheons/common/config"
	pkgredis "github.com/heliantheons/common/redis"
)

func TestMain(m *testing.M) {
	directory, err := os.MkdirTemp("", "aegis-passkey-test-")
	if err != nil {
		panic(err)
	}
	previous, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "config.toml"), []byte("[aegis]\n"), 0o600); err != nil {
		panic(err)
	}
	if err := os.Chdir(directory); err != nil {
		panic(err)
	}
	baseconfig.LoadAegis()
	if err := os.Chdir(previous); err != nil {
		panic(err)
	}
	code := m.Run()
	if err := os.RemoveAll(directory); err != nil {
		panic(err)
	}
	os.Exit(code)
}

type memoryCeremonyRedis struct {
	pkgredis.Client
	values map[string]string
}

func (r *memoryCeremonyRedis) Get(_ context.Context, key string) (string, error) {
	val, ok := r.values[key]
	if !ok {
		return "", pkgredis.ErrNil
	}
	return val, nil
}

func (r *memoryCeremonyRedis) Set(_ context.Context, key string, value any, _ time.Duration) error {
	if r.values == nil {
		r.values = make(map[string]string)
	}
	switch v := value.(type) {
	case string:
		r.values[key] = v
	case []byte:
		r.values[key] = string(v)
	default:
		return errors.New("unsupported redis value")
	}
	return nil
}

func (r *memoryCeremonyRedis) Del(_ context.Context, keys ...string) error {
	for _, key := range keys {
		delete(r.values, key)
	}
	return nil
}

func TestPasskeyInitiateAndLoginUseFlowSingleSlot(t *testing.T) {
	t.Parallel()

	redisStub := &memoryCeremonyRedis{}
	manager := cache.NewManager(nil, redisStub)
	t.Cleanup(manager.Close)

	webauthnSvc, err := webauthn.NewService(manager, nil)
	if err != nil {
		t.Fatalf("webauthn.NewService() error = %v", err)
	}
	provider := NewProvider(webauthnSvc)
	flow := types.NewAuthFlow(&types.AuthRequest{}, time.Minute, time.Hour)
	wantKey := config.GetCacheKeyPrefix("webauthn-ceremony") + "flow:" + flow.ID

	if _, err := provider.Initiate(t.Context(), nil, ""); err == nil {
		t.Fatal("Initiate(nil) error = nil, want error")
	}

	firstResp, err := provider.Initiate(t.Context(), &idp.InitiateContext{Flow: flow}, "")
	if err != nil {
		t.Fatalf("first Initiate() error = %v", err)
	}
	firstOpts, ok := firstResp.Options.(*protocol.CredentialAssertion)
	if !ok || firstOpts == nil || firstResp.Location != "" {
		t.Fatalf("first Initiate() resp = %+v, want *protocol.CredentialAssertion options only", firstResp)
	}
	firstStored := redisStub.values[wantKey]
	if firstStored == "" {
		t.Fatalf("ceremony not saved under %q; keys=%v", wantKey, redisStub.values)
	}

	secondResp, err := provider.Initiate(t.Context(), &idp.InitiateContext{Flow: flow}, "")
	if err != nil {
		t.Fatalf("second Initiate() error = %v", err)
	}
	if _, ok := secondResp.Options.(*protocol.CredentialAssertion); !ok {
		t.Fatalf("second Initiate() options = %T, want *protocol.CredentialAssertion", secondResp.Options)
	}
	if len(redisStub.values) != 1 || redisStub.values[wantKey] == "" || redisStub.values[wantKey] == firstStored {
		t.Fatalf("redis entries = %d, want 1 overwritten ceremony under %q", len(redisStub.values), wantKey)
	}

	if _, err := provider.Login(t.Context(), `{}`); err == nil || !strings.Contains(err.Error(), "auth flow id") {
		t.Fatalf("Login() without LoginContext error = %v, want auth flow id error", err)
	}

	if _, err := provider.Login(t.Context(), `{}`, &idp.LoginContext{FlowID: "other-flow"}); err == nil || !strings.Contains(err.Error(), "ceremony not found") {
		t.Fatalf("Login() with foreign flow error = %v, want ceremony not found", err)
	}
	if redisStub.values[wantKey] == "" {
		t.Fatal("foreign flow attempt removed legitimate flow ceremony")
	}

	if _, err := provider.Login(t.Context(), `not-json`, &idp.LoginContext{FlowID: flow.ID}); err == nil || !strings.Contains(err.Error(), "parse credential assertion") {
		t.Fatalf("Login() with matching flow error = %v, want parse credential assertion failure", err)
	}
}
