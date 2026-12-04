package events

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/heliantheon/aegis/internal/types"
	commoneventing "github.com/heliantheon/common/eventing"
)

func TestChallengePublisherPublishesCloudEvents(t *testing.T) {
	type captured struct {
		contentType string
		event       commoneventing.Event
	}
	received := make(chan captured, 3)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev commoneventing.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Errorf("decode cloud event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- captured{contentType: r.Header.Get("Content-Type"), event: ev}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	bus, err := commoneventing.New(commoneventing.Config{
		Endpoint: srv.URL,
		Source:   DefaultSource,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("commoneventing.New() error = %v", err)
	}
	pub := NewChallengePublisher(bus)

	ch := &types.Challenge{
		ID:          "ch-001",
		ClientID:    "atlas",
		Audience:    "iris",
		Type:        "staff:verify",
		ChannelType: types.ChannelTypeEmailOTP,
		Channel:     "heliannuuthus@gmail.com",
		IP:          "198.51.100.10",
	}

	pub.PublishChallengeInitiated(t.Context(), ch, "")
	pub.PublishChallengeFailed(t.Context(), ch, "198.51.100.11", "invalid_proof")
	pub.PublishChallengeVerified(t.Context(), ch, "198.51.100.12")

	gotByType := map[string]commoneventing.Event{}
	deadline := time.After(3 * time.Second)
	for len(gotByType) < 3 {
		select {
		case cap := <-received:
			if cap.contentType != commoneventing.ContentTypeCloudEvents {
				t.Fatalf("Content-Type = %q, want %q", cap.contentType, commoneventing.ContentTypeCloudEvents)
			}
			gotByType[cap.event.Type] = cap.event
		case <-deadline:
			t.Fatalf("timed out waiting for 3 events, got %d", len(gotByType))
		}
	}

	initiated, ok := gotByType[EventTypeChallengeInitiated]
	if !ok {
		t.Fatalf("missing %s", EventTypeChallengeInitiated)
	}
	if initiated.SpecVersion != commoneventing.SpecVersionV1 || initiated.Source != DefaultSource || initiated.Subject != "ch-001" {
		t.Fatalf("unexpected envelope: %#v", initiated)
	}
	rawData, err := json.Marshal(initiated.Data)
	if err != nil {
		t.Fatalf("marshal initiated data: %v", err)
	}
	var data ChallengeEventData
	if err := json.Unmarshal(rawData, &data); err != nil {
		t.Fatalf("unmarshal event data: %v", err)
	}
	if data.ClientID != "atlas" || data.Audience != "iris" || data.ChannelType != "email-code" || data.Channel != "heliannuuthus@gmail.com" || data.IP != "198.51.100.10" {
		t.Fatalf("unexpected initiated data: %#v", data)
	}

	failed := gotByType[EventTypeChallengeFailed]
	rawFailed, err := json.Marshal(failed.Data)
	if err != nil {
		t.Fatalf("marshal failed data: %v", err)
	}
	var failedData ChallengeEventData
	if err := json.Unmarshal(rawFailed, &failedData); err != nil {
		t.Fatalf("unmarshal failed data: %v", err)
	}
	if failedData.Reason != "invalid_proof" || failedData.IP != "198.51.100.11" {
		t.Fatalf("unexpected failed data: %#v", failedData)
	}

	if _, ok := gotByType[EventTypeChallengeVerified]; !ok {
		t.Fatalf("missing %s", EventTypeChallengeVerified)
	}
}
