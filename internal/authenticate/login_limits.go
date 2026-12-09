package authenticate

import (
	"context"
	"fmt"

	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/common/accessctl"
	"github.com/heliantheons/common/crypto/kdf"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/throttle"
)

type failureRecorder interface {
	Strike(context.Context, *accessctl.Policy) (accessctl.ACAction, int)
}

type loginLimiter interface {
	Peek(context.Context, string, map[string]int) (*throttle.Result, error)
	Allow(context.Context, string, map[string]int) (*throttle.Result, error)
}

// LoginAccess 管理登录限流策略，不参与握手或证明验证。
type LoginAccess struct {
	failures failureRecorder
	requests loginLimiter
}

// NewLoginAccess 创建登录访问控制组件，复用同一个底层节流器。
func NewLoginAccess(failures *accessctl.Manager, requests *throttle.Throttler) *LoginAccess {
	if failures == nil || requests == nil {
		panic("authenticate: login access requires both limiters")
	}
	return &LoginAccess{failures: failures, requests: requests}
}

func (a *LoginAccess) probePasswordLogin(ctx context.Context, flow *types.AuthFlow, principal string) error {
	if idp.NormalizePasswordPrincipal(principal) == "" {
		return autherrors.NewInvalidRequest("password principal is required")
	}
	failure := buildACPolicy(flow, principal)
	limits := map[string]int{failure.Window.String(): failure.Threshold}
	blocked, err := a.requests.Peek(ctx, failure.Key, limits)
	if err != nil {
		return errs.Internal(fmt.Errorf("check password failure limit: %w", err))
	}
	if !blocked.Allowed {
		return autherrors.NewTooManyRequests(max(1, blocked.RetryAfter))
	}
	policies := []*accessctl.Policy{
		accessctl.NewPolicy(types.RateLimitKeyPrefixLoginInit + loginAccountKey(flow, principal)).RateLimits(config.GetLoginInitiateLimits()),
		accessctl.NewPolicy(types.RateLimitKeyPrefixLoginInitIP + kdf.SHA256Hex(helpers.RemoteIPFrom(ctx))).RateLimits(config.GetLoginInitiateIPLimits()),
	}
	for _, policy := range policies {
		result, err := a.requests.Allow(ctx, policy.Key, policy.Limits)
		if err != nil {
			return errs.Internal(fmt.Errorf("limit password initialization: %w", err))
		}
		if !result.Allowed {
			return autherrors.NewTooManyRequests(max(1, result.RetryAfter))
		}
	}
	return nil
}

func (a *LoginAccess) recordFailure(ctx context.Context, flow *types.AuthFlow, principal string) error {
	if action, retryAfter := a.failures.Strike(ctx, buildACPolicy(flow, principal)); action == accessctl.ACRateLimited {
		return autherrors.NewTooManyRequests(retryAfter)
	}
	return nil
}

// buildACPolicy 账号失败计数按应用和连接隔离，账号标识只以摘要进入 Redis key。
func buildACPolicy(flow *types.AuthFlow, principal string) *accessctl.Policy {
	return accessctl.NewPolicy(types.RateLimitKeyPrefixLoginFail + loginAccountKey(flow, principal)).
		FailWindow(config.GetLoginACFailWindow(flow.Connection)).
		ThrottleAt(config.GetLoginACThreshold(flow.Connection))
}

func loginAccountKey(flow *types.AuthFlow, principal string) string {
	clientID := flow.Request.ClientID
	if flow.Connection == idp.TypeUser || flow.Connection == idp.TypeStaff {
		principal = idp.NormalizePasswordPrincipal(principal)
	}
	return clientID + ":" + flow.Connection + ":" + kdf.SHA256Hex(principal)
}
