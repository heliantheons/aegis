package config

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestOPAQUEMasterKeyRequiresIndependentSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 48)
	t.Setenv("AEGIS_OPAQUE_MASTER_KEY", "")
	setHTTPTestConfig(t, "sso.master-key", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 48)))
	for _, tt := range []struct {
		name, value string
		valid       bool
	}{
		{"missing does not fall back to sso", "", false},
		{"malformed base64", "invalid!", false},
		{"wrong seed length", base64.RawURLEncoding.EncodeToString(seed[:32]), false},
		{"independent seed", base64.RawURLEncoding.EncodeToString(seed), true},
		{"surrounding whitespace", " " + base64.RawURLEncoding.EncodeToString(seed) + "\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setHTTPTestConfig(t, "opaque.master-key", tt.value)
			got, err := GetOPAQUEMasterKeyBytes()
			if tt.valid {
				if err != nil || !bytes.Equal(got, seed) {
					t.Fatalf("GetOPAQUEMasterKeyBytes() did not return the independent seed: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "opaque.master-key") {
				t.Fatalf("GetOPAQUEMasterKeyBytes() error = %v, want invalid opaque configuration", err)
			}
		})
	}
}

func TestOPAQUEMasterKeyEnvironmentOverride(t *testing.T) {
	previous := Cfg().Get("opaque.master-key")
	Cfg().Set("opaque.master-key", nil)
	t.Cleanup(func() { Cfg().Set("opaque.master-key", previous) })
	seed := bytes.Repeat([]byte{0x24}, 48)
	t.Setenv("AEGIS_OPAQUE_MASTER_KEY", base64.RawURLEncoding.EncodeToString(seed))
	got, err := GetOPAQUEMasterKeyBytes()
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("GetOPAQUEMasterKeyBytes() did not read AEGIS_OPAQUE_MASTER_KEY: %v", err)
	}
}
