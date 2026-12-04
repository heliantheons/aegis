package config

import "testing"

func TestValidateChaosMailAndEventingConfig(t *testing.T) {
	setHTTPTestConfig(t, "mail.chaos.endpoint", "http://chaos.heliantheon-system.svc.cluster.local:18000/")
	setHTTPTestConfig(t, "mail.chaos.audience", "")
	setHTTPTestConfig(t, "mail.chaos.client-id", "")

	if !IsChaosMailEnabled() {
		t.Fatal("expected IsChaosMailEnabled() = true")
	}
	cfg := GetChaosMailConfig()
	if cfg.Endpoint != "http://chaos.heliantheon-system.svc.cluster.local:18000" {
		t.Fatalf("Endpoint = %q, trailing slash should be trimmed", cfg.Endpoint)
	}
	if cfg.Audience != "chaos" || cfg.ClientID != "chaos" {
		t.Fatalf("defaults mismatch: %#v", cfg)
	}
	if err := validateChaosMailConfig(); err != nil {
		t.Fatalf("validateChaosMailConfig() unexpected error: %v", err)
	}

	setHTTPTestConfig(t, "mail.chaos.endpoint", "ftp://chaos.invalid")
	if err := validateChaosMailConfig(); err == nil {
		t.Fatal("expected invalid scheme error for mail.chaos.endpoint")
	}

	setHTTPTestConfig(t, "eventing.broker-url", "")
	if err := validateEventingConfig(); err != nil {
		t.Fatalf("empty eventing.broker-url should be optional, got %v", err)
	}
	setHTTPTestConfig(t, "eventing.broker-url", "https://events.heliannuuthus.com/v1/events")
	if err := validateEventingConfig(); err != nil {
		t.Fatalf("valid broker-url rejected: %v", err)
	}
	setHTTPTestConfig(t, "eventing.broker-url", "https://user:pass@events.heliannuuthus.com/v1/events")
	if err := validateEventingConfig(); err == nil {
		t.Fatal("expected error for broker-url with credentials")
	}
}
