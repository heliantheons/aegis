package events

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/heliantheons/aegis/internal/types"
	cryptoutil "github.com/heliantheons/common/crypto"
	commoneventing "github.com/heliantheons/common/eventing"
)

type recordingBus struct {
	syncEvents  []commoneventing.Event
	asyncEvents []commoneventing.Event
	publishErr  error
}

func (b *recordingBus) Publish(_ context.Context, ev commoneventing.Event) error {
	b.syncEvents = append(b.syncEvents, ev)
	return b.publishErr
}

func (b *recordingBus) PublishAsync(_ context.Context, ev commoneventing.Event) {
	b.asyncEvents = append(b.asyncEvents, ev)
}

func TestChallengePublisherSealsDeliveryDataAndRoutesByChannelType(t *testing.T) {
	kem := hpke.DHKEM(ecdh.X25519())
	pubKey, privKey, err := cryptoutil.GenerateHPKEKeyPair(kem)
	if err != nil {
		t.Fatalf("GenerateHPKEKeyPair() error = %v", err)
	}
	privRaw, err := privKey.Bytes()
	if err != nil {
		t.Fatalf("privKey.Bytes() error = %v", err)
	}
	sealer, err := cryptoutil.NewHPKESealer("mail-2026-01", pubKey)
	if err != nil {
		t.Fatalf("NewHPKESealer() error = %v", err)
	}
	opener, err := cryptoutil.NewHPKEOpenerFromSpec(kem, "mail-2026-01:"+cryptoutil.EncodeKey(privRaw))
	if err != nil {
		t.Fatalf("NewHPKEOpenerFromSpec() error = %v", err)
	}

	bus := &recordingBus{}
	pub := NewChallengePublisher(bus, "aegis", map[string]cryptoutil.Sealer{
		string(types.ChannelTypeEmailOTP): sealer,
	})

	exp := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	ch := &types.Challenge{
		ID:          "ch-001",
		ClientID:    "atlas",
		Audience:    "chaos",
		Type:        "login",
		ChannelType: types.ChannelTypeEmailOTP,
		Channel:     "user@example.com",
		IP:          "198.51.100.10",
		ExpiresAt:   exp,
		DeliveryData: map[string]any{
			"code":  "654321",
			"scene": "otp_login",
		},
	}

	if err := pub.PublishChallengeInitiated(t.Context(), ch, ""); err != nil {
		t.Fatalf("PublishChallengeInitiated() error = %v", err)
	}
	pub.PublishChallengeFailed(t.Context(), ch, "198.51.100.11", "invalid_proof")
	pub.PublishChallengeVerified(t.Context(), ch, "198.51.100.12")

	if len(bus.syncEvents) != 1 {
		t.Fatalf("syncEvents len = %d, want 1", len(bus.syncEvents))
	}
	if len(bus.asyncEvents) != 2 {
		t.Fatalf("asyncEvents len = %d, want 2", len(bus.asyncEvents))
	}

	initiated := bus.syncEvents[0]
	if initiated.Type() != "com.heliantheons.challenge.email-code.initiated" {
		t.Fatalf("initiated.Type() = %q, want com.heliantheons.challenge.email-code.initiated", initiated.Type())
	}
	if initiated.Source() != "aegis" || initiated.Subject() != "ch-001" {
		t.Fatalf("unexpected metadata: source=%q subject=%q", initiated.Source(), initiated.Subject())
	}

	// Ensure plaintext OTP does not appear anywhere in raw event JSON.
	rawEvent, err := json.Marshal(initiated)
	if err != nil {
		t.Fatalf("json.Marshal(initiated) error = %v", err)
	}
	if string(rawEvent) == "" || contains(string(rawEvent), "654321") {
		t.Fatalf("plaintext OTP leaked in event payload: %s", string(rawEvent))
	}

	var data ChallengeEventData
	if err := initiated.DataAs(&data); err != nil {
		t.Fatalf("DataAs() error = %v", err)
	}
	if data.SealedPayload == nil {
		t.Fatal("expected SealedPayload to be populated on email-code initiated event")
	}
	if data.Channel != "user@example.com" || data.ChannelType != "email-code" || data.IP != "198.51.100.10" {
		t.Fatalf("unexpected ChallengeEventData: %+v", data)
	}
	if data.ExpiresAt == nil || !data.ExpiresAt.Equal(exp) {
		t.Fatalf("ExpiresAt = %v, want %v", data.ExpiresAt, exp)
	}

	var decrypted struct {
		Code  string `json:"code"`
		Scene string `json:"scene"`
	}
	if err := commoneventing.OpenPayload(t.Context(), opener, initiated, *data.SealedPayload, &decrypted); err != nil {
		t.Fatalf("OpenPayload() error = %v", err)
	}
	if decrypted.Code != "654321" || decrypted.Scene != "otp_login" {
		t.Fatalf("unexpected decrypted payload: %+v", decrypted)
	}

	// Verified & failed events must be async, channel-scoped, and never contain SealedPayload.
	if bus.asyncEvents[0].Type() != "com.heliantheons.challenge.email-code.failed" {
		t.Fatalf("failed type = %q", bus.asyncEvents[0].Type())
	}
	var failedData ChallengeEventData
	if err := bus.asyncEvents[0].DataAs(&failedData); err != nil {
		t.Fatalf("failed DataAs() error = %v", err)
	}
	if failedData.Reason != "invalid_proof" || failedData.SealedPayload != nil {
		t.Fatalf("unexpected failedData: %+v", failedData)
	}

	if bus.asyncEvents[1].Type() != "com.heliantheons.challenge.email-code.verified" {
		t.Fatalf("verified type = %q", bus.asyncEvents[1].Type())
	}
}

func TestChallengePublisherSyncPublishFailureAndMissingSealer(t *testing.T) {
	ch := &types.Challenge{
		ID:           "ch-002",
		ChannelType:  types.ChannelTypeEmailOTP,
		Channel:      "user@example.com",
		DeliveryData: map[string]any{"code": "111222", "scene": "otp_login"},
	}

	// Missing sealer returns error.
	bus := &recordingBus{}
	pubNoSealer := NewChallengePublisher(bus, "aegis", nil)
	if err := pubNoSealer.PublishChallengeInitiated(t.Context(), ch, ""); err == nil {
		t.Fatal("expected error when sealer is missing for DeliveryData")
	}

	// Bus Publish failure propagates for delivery events.
	pubKey, _, err := cryptoutil.GenerateHPKEKeyPair(hpke.DHKEM(ecdh.X25519()))
	if err != nil {
		t.Fatalf("GenerateHPKEKeyPair() error = %v", err)
	}
	sealer, err := cryptoutil.NewHPKESealer("mail-2026-01", pubKey)
	if err != nil {
		t.Fatalf("NewHPKESealer() error = %v", err)
	}
	bus.publishErr = errors.New("keryx unavailable")
	pub := NewChallengePublisher(bus, "aegis", map[string]cryptoutil.Sealer{
		string(types.ChannelTypeEmailOTP): sealer,
	})
	if err := pub.PublishChallengeInitiated(t.Context(), ch, ""); err == nil {
		t.Fatal("expected sync publish error to propagate")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
