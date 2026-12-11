package idp

import (
	"testing"

	"github.com/go-json-experiment/json/jsontext"
)

func TestInitiateContextDecodeParams(t *testing.T) {
	t.Parallel()

	ctx := &InitiateContext{
		Params: jsontext.Value(`{"principal":"alice@example.com","ke1":"abc123"}`),
	}
	var got struct {
		Principal string `json:"principal"`
		KE1       string `json:"ke1"`
	}
	if err := ctx.DecodeParams(&got); err != nil {
		t.Fatalf("DecodeParams() error = %v", err)
	}
	if got.Principal != "alice@example.com" || got.KE1 != "abc123" {
		t.Fatalf("DecodeParams() = %+v", got)
	}

	var emptyCtx *InitiateContext
	if err := emptyCtx.DecodeParams(&got); err == nil {
		t.Fatal("DecodeParams(nil) error = nil, want error")
	}
	if err := (&InitiateContext{}).DecodeParams(&got); err == nil {
		t.Fatal("DecodeParams(empty) error = nil, want error")
	}
}

func TestLoginContextFromParams(t *testing.T) {
	t.Parallel()

	want := &LoginContext{
		FlowID:    "flow-1",
		Principal: "Alice@Example.COM",
		Strategy:  "password",
	}
	got := LoginContextFromParams([]any{"app-1", "Alice@Example.COM", want})
	if got != want {
		t.Fatalf("LoginContextFromParams() = %+v, want %+v", got, want)
	}

	empty := LoginContextFromParams([]any{"app-1"})
	if empty == nil || empty.FlowID != "" || empty.Principal != "" {
		t.Fatalf("LoginContextFromParams(missing) = %+v, want zero LoginContext", empty)
	}
}
