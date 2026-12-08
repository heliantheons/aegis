package config

import (
	"testing"

	cryptoutil "github.com/heliantheons/common/crypto"
)

func TestValidateEventingConfig(t *testing.T) {
	setHTTPTestConfig(t, "eventing.endpoint", "")
	setHTTPTestConfig(t, "eventing.email-code-seal-key", "")
	if err := validateEventingConfig(); err != nil {
		t.Fatalf("empty eventing.endpoint should be optional, got %v", err)
	}

	setHTTPTestConfig(t, "eventing.endpoint", "http://keryx.heliantheon-system.svc.cluster.local:8080/events")
	if err := validateEventingConfig(); err == nil {
		t.Fatal("expected error when eventing is enabled without email-code seal key")
	}

	pub, _, err := cryptoutil.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair() error = %v", err)
	}
	setHTTPTestConfig(t, "eventing.email-code-seal-key", "mail-2026-01:"+cryptoutil.EncodeKey(pub.Bytes()))
	if err := validateEventingConfig(); err != nil {
		t.Fatalf("valid eventing config rejected: %v", err)
	}

	setHTTPTestConfig(t, "eventing.email-code-seal-key", "bad-spec")
	if err := validateEventingConfig(); err == nil {
		t.Fatal("expected invalid seal key spec error")
	}

	setHTTPTestConfig(t, "eventing.email-code-seal-key", "mail-2026-01:"+cryptoutil.EncodeKey(pub.Bytes()))
	setHTTPTestConfig(t, "eventing.endpoint", "https://user:pass@keryx.heliannuuthus.com/events")
	if err := validateEventingConfig(); err == nil {
		t.Fatal("expected error for endpoint with credentials")
	}
}
