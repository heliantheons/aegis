package cache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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

	if err := manager.SaveChallengeToken(context.Background(), "", time.Minute); err == nil {
		t.Fatal("SaveChallengeToken() with empty jti succeeded, want error")
	}
	if err := manager.SaveChallengeToken(context.Background(), "jti-1", 0); err == nil {
		t.Fatal("SaveChallengeToken() with zero ttl succeeded, want error")
	}
	if err := manager.ConsumeChallengeToken(context.Background(), "missing-jti"); !errors.Is(err, ErrChallengeTokenNotFound) {
		t.Fatalf("ConsumeChallengeToken(missing) error = %v, want %v", err, ErrChallengeTokenNotFound)
	}

	if err := manager.SaveChallengeToken(context.Background(), "jti-1", 5*time.Minute); err != nil {
		t.Fatalf("SaveChallengeToken() error = %v", err)
	}
	if err := manager.ConsumeChallengeToken(context.Background(), "jti-1"); err != nil {
		t.Fatalf("first ConsumeChallengeToken() error = %v", err)
	}
	if err := manager.ConsumeChallengeToken(context.Background(), "jti-1"); !errors.Is(err, ErrChallengeTokenNotFound) {
		t.Fatalf("second ConsumeChallengeToken() error = %v, want %v", err, ErrChallengeTokenNotFound)
	}
}
