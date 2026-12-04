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

	setHTTPTestConfig(t, "eventing.endpoint", "")
	if err := validateEventingConfig(); err != nil {
		t.Fatalf("empty eventing.endpoint should be optional, got %v", err)
	}
	setHTTPTestConfig(t, "eventing.endpoint", "http://event-bus.eventing.svc.cluster.local:8080/v1/events")
	if err := validateEventingConfig(); err != nil {
		t.Fatalf("valid endpoint rejected: %v", err)
	}
	setHTTPTestConfig(t, "eventing.endpoint", "https://user:pass@events.heliannuuthus.com/v1/events")
	if err := validateEventingConfig(); err == nil {
		t.Fatal("expected error for endpoint with credentials")
	}
}
