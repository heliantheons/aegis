package idp

import "testing"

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
