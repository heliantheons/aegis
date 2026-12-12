package idp

import "context"

type (
	appIDContextKey  struct{}
	flowIDContextKey struct{}
)

// WithAppID 将 appID 注入 context
func WithAppID(ctx context.Context, appID string) context.Context {
	return context.WithValue(ctx, appIDContextKey{}, appID)
}

// AppIDFromContext 从 context 中提取 appID
func AppIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(appIDContextKey{}).(string); ok {
		return v
	}
	return ""
}

// WithFlowID 将受信任的 AuthFlow ID 注入 context
func WithFlowID(ctx context.Context, flowID string) context.Context {
	return context.WithValue(ctx, flowIDContextKey{}, flowID)
}

// FlowIDFromContext 从 context 中提取受信任的 AuthFlow ID
func FlowIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(flowIDContextKey{}).(string); ok {
		return v
	}
	return ""
}
