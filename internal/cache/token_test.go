package cache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthCodeIsConsumedOnce(t *testing.T) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() error = %v", err)
	}
	testDirectory := t.TempDir()
	configPath := filepath.Join(testDirectory, "config.toml")
	if err := os.WriteFile(configPath, []byte("[aegis.cache.auth_code]\nprefix = \"test:code:\"\n"), 0o600); err != nil {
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

	if err := manager.SetAuthCode(context.Background(), "code-1", []byte(`{"id":"flow-1"}`), time.Minute); err != nil {
		t.Fatalf("SetAuthCode() error = %v", err)
	}
	gotCode, err := manager.ConsumeAuthCode(context.Background(), "code-1")
	if err != nil || string(gotCode) != `{"id":"flow-1"}` {
		t.Fatalf("first ConsumeAuthCode() = %q, %v; want flow payload", string(gotCode), err)
	}
	if _, err := manager.ConsumeAuthCode(context.Background(), "code-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second ConsumeAuthCode() error = %v, want %v", err, ErrNotFound)
	}
}

func TestChallengeTokenIsSavedAndConsumedOnceByJTI(t *testing.T) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() error = %v", err)
	}
	testDirectory := t.TempDir()
	configPath := filepath.Join(testDirectory, "config.toml")
	if err := os.WriteFile(configPath, []byte("[aegis.cache.challenge_token]\nprefix = \"test:ch:tok:\"\n"), 0o600); err != nil {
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

	if err := manager.SetChallengeToken(context.Background(), "", time.Minute); err == nil {
		t.Fatal("SetChallengeToken() with empty jti succeeded, want error")
	}
	if err := manager.SetChallengeToken(context.Background(), "jti-1", 0); err == nil {
		t.Fatal("SetChallengeToken() with zero ttl succeeded, want error")
	}
	if err := manager.ConsumeChallengeToken(context.Background(), "missing-jti"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ConsumeChallengeToken(missing) error = %v, want %v", err, ErrNotFound)
	}

	if err := manager.SetChallengeToken(context.Background(), "jti-1", 5*time.Minute); err != nil {
		t.Fatalf("SetChallengeToken() error = %v", err)
	}
	if err := manager.ConsumeChallengeToken(context.Background(), "jti-1"); err != nil {
		t.Fatalf("first ConsumeChallengeToken() error = %v", err)
	}
	if err := manager.ConsumeChallengeToken(context.Background(), "jti-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second ConsumeChallengeToken() error = %v, want %v", err, ErrNotFound)
	}
}
