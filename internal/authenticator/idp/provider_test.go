package idp

import "testing"

func TestLoginPrincipal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params []any
		want   string
		ok     bool
	}{
		{name: "principal follows app id", params: []any{"grafana", "user@example.com", "password", ""}, want: "user@example.com", ok: true},
		{name: "missing principal", params: []any{"grafana"}},
		{name: "empty principal", params: []any{"grafana", ""}},
		{name: "non-string principal", params: []any{"grafana", 42}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := LoginPrincipal(tt.params...)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("LoginPrincipal() = (%q, %v), want (%q, %v)", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestFlowIDContext(t *testing.T) {
	t.Parallel()

	ctx := WithAppID(t.Context(), "app-1")
	ctx = WithFlowID(ctx, "flow-1")
	if got := AppIDFromContext(ctx); got != "app-1" {
		t.Fatalf("AppIDFromContext() = %q, want %q", got, "app-1")
	}
	if got := FlowIDFromContext(ctx); got != "flow-1" {
		t.Fatalf("FlowIDFromContext() = %q, want %q", got, "flow-1")
	}
	if got := FlowIDFromContext(t.Context()); got != "" {
		t.Fatalf("FlowIDFromContext(empty) = %q, want empty", got)
	}
}
