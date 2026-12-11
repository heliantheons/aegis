package cache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOPAQUESessionsAreConsumedOnce(t *testing.T) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() error = %v", err)
	}
	testDirectory := t.TempDir()
	configPath := filepath.Join(testDirectory, "config.toml")
	if err := os.WriteFile(configPath, []byte("[aegis.cache.opaque_reg]\nprefix = \"test:opaque:reg:\"\n[aegis.cache.opaque_login]\nprefix = \"test:opaque:login:\"\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	if err := os.Chdir(testDirectory); err != nil {
		t.Fatalf("os.Chdir() error = %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(workingDirectory); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	redis := &oauthRedisStub{}
	manager := &Manager{redis: redis}

	reg := &OPAQUERegistrationSession{OpenID: "user-1"}
	if err := manager.SaveOPAQUERegistrationSession(context.Background(), "reg-1", reg, time.Minute); err != nil {
		t.Fatalf("SaveOPAQUERegistrationSession() error = %v", err)
	}
	gotReg, err := manager.ConsumeOPAQUERegistrationSession(context.Background(), "reg-1")
	if err != nil {
		t.Fatalf("first ConsumeOPAQUERegistrationSession() error = %v", err)
	}
	if gotReg.OpenID != "user-1" {
		t.Fatalf("gotReg.OpenID = %q, want user-1", gotReg.OpenID)
	}
	if _, err := manager.ConsumeOPAQUERegistrationSession(context.Background(), "reg-1"); !errors.Is(err, ErrOPAQUESessionNotFound) {
		t.Fatalf("second ConsumeOPAQUERegistrationSession() error = %v, want %v", err, ErrOPAQUESessionNotFound)
	}

	login := &OPAQUELoginSession{
		FlowID:            "flow-1",
		Connection:        "staff",
		Principal:         "alice@example.com",
		OpenID:            "user-1",
		TOpenID:           "staff-1",
		ExpectedClientMAC: []byte("sealed-mac"),
	}
	if err := manager.SaveOPAQUELoginSession(context.Background(), login, time.Minute); err != nil {
		t.Fatalf("SaveOPAQUELoginSession() error = %v", err)
	}
	overwritten := &OPAQUELoginSession{
		FlowID:            "flow-1",
		Connection:        "staff",
		Principal:         "alice@example.com",
		OpenID:            "user-1",
		TOpenID:           "staff-1",
		ExpectedClientMAC: []byte("sealed-mac-2"),
	}
	if err := manager.SaveOPAQUELoginSession(context.Background(), overwritten, time.Minute); err != nil {
		t.Fatalf("second SaveOPAQUELoginSession() error = %v", err)
	}
	if len(redis.values) != 1 {
		t.Fatalf("redis login entries = %d, want 1 single-slot overwrite per flow", len(redis.values))
	}
	if _, err := manager.ConsumeOPAQUELoginSession(context.Background(), "other-flow"); !errors.Is(err, ErrOPAQUESessionNotFound) {
		t.Fatalf("foreign flow consumed a session: %v", err)
	}
	gotLogin, err := manager.ConsumeOPAQUELoginSession(context.Background(), "flow-1")
	if err != nil {
		t.Fatalf("first ConsumeOPAQUELoginSession() error = %v", err)
	}
	if gotLogin.OpenID != "user-1" || string(gotLogin.ExpectedClientMAC) != "sealed-mac-2" {
		t.Fatal("login state or overwritten sealed MAC did not round-trip")
	}
	if _, err := manager.ConsumeOPAQUELoginSession(context.Background(), "flow-1"); !errors.Is(err, ErrOPAQUESessionNotFound) {
		t.Fatalf("second ConsumeOPAQUELoginSession() error = %v, want %v", err, ErrOPAQUESessionNotFound)
	}
}
