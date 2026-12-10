package accessctl

import (
	"context"
	"fmt"
	"strings"

	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/types"
	commonac "github.com/heliantheons/common/accessctl"
	"github.com/heliantheons/common/crypto/kdf"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/logger"
	pkgredis "github.com/heliantheons/common/redis"
	"github.com/heliantheons/common/throttle"
)

// Manager 收敛 Aegis 所有登录与 Challenge 的访问控制策略（频率限流、失败计数、动态人机验证）。
// 底层全部委托 common/accessctl.Manager[Action]，保持 fail-closed 语义。
type Manager struct {
	core *commonac.Manager[Action]
}

// NewManager 创建 Aegis 访问控制管理器。
func NewManager(redisClient pkgredis.Client) *Manager {
	if redisClient == nil {
		panic("accessctl: redis client is required")
	}
	throttler := throttle.NewThrottler(redisClient)
	return &Manager{
		core: commonac.NewManager(throttler, RateLimited),
	}
}

// ProbeLogin 只读评估登录账号当前的失败状态（人机验证 / 锁定）。
// 若当前 AuthFlow 中人机验证已通过，则清除返回决策中的 Captcha 位。
func (m *Manager) ProbeLogin(ctx context.Context, flow *types.AuthFlow, principal string) (Decision, error) {
	if idp.NormalizePasswordPrincipal(principal) == "" {
		return Decision{}, autherrors.NewInvalidRequest("password principal is required")
	}
	rule := config.GetAccessCtlRule(config.ACScopeLogin, flow.Connection)
	policy := m.buildFailPolicy(types.ACKeyPrefixLoginFail+loginAccountKey(flow, principal), rule)
	if policy == nil {
		return Decision{}, nil
	}
	decision, err := m.core.Probe(ctx, policy)
	if err != nil {
		return Decision{}, errs.Internal(fmt.Errorf("probe login access control: %w", err))
	}
	if decision.Has(Captcha) && isCaptchaVerified(flow) {
		decision.Action &^= Captcha
	}
	return decision, nil
}

// ProbeLoginInit 在密码认证握手前检查账号失败状态（人机验证 / 锁定）以及账号与 IP 请求频率。
// 命中锁定或未完成的人机验证时提前返回，不消耗请求频率配额。
func (m *Manager) ProbeLoginInit(ctx context.Context, flow *types.AuthFlow, principal string) (Decision, error) {
	decision, err := m.ProbeLogin(ctx, flow, principal)
	if err != nil || !decision.Allowed() {
		return decision, err
	}
	rule := config.GetAccessCtlRule(config.ACScopeLogin, flow.Connection)
	var policies []*commonac.Policy[Action]
	if len(rule.Rate) > 0 {
		policies = append(policies, m.core.Policy(types.ACKeyPrefixLoginRate+loginAccountKey(flow, principal)).RateLimits(rule.Rate))
	}
	if ip := strings.TrimSpace(helpers.RemoteIPFrom(ctx)); ip != "" && len(rule.IP) > 0 {
		policies = append(policies, m.core.Policy(types.ACKeyPrefixLoginIP+kdf.SHA256Hex(ip)).RateLimits(rule.IP))
	}
	if len(policies) == 0 {
		return Decision{}, nil
	}
	rateDecision, err := m.core.ProbeRate(ctx, policies...)
	if err != nil {
		return Decision{}, errs.Internal(fmt.Errorf("probe login request rate: %w", err))
	}
	return rateDecision, nil
}

// RecordLoginFailure 记录一次登录凭证失败并评估命中的控制动作（Captcha / RateLimited）。
func (m *Manager) RecordLoginFailure(ctx context.Context, flow *types.AuthFlow, principal string) (Decision, error) {
	if idp.NormalizePasswordPrincipal(principal) == "" {
		return Decision{}, nil
	}
	rule := config.GetAccessCtlRule(config.ACScopeLogin, flow.Connection)
	policy := m.buildFailPolicy(types.ACKeyPrefixLoginFail+loginAccountKey(flow, principal), rule)
	if policy == nil {
		return Decision{}, nil
	}
	decision, err := m.core.Strike(ctx, policy)
	if err != nil {
		return Decision{}, errs.Internal(fmt.Errorf("record login failure: %w", err))
	}
	return decision, nil
}

// ResetLoginFailure 在登录认证成功后清理账号失败计数（失败仅告警，不阻断登录）。
func (m *Manager) ResetLoginFailure(ctx context.Context, flow *types.AuthFlow, principal string) {
	if idp.NormalizePasswordPrincipal(principal) == "" {
		return
	}
	key := types.ACKeyPrefixLoginFail + loginAccountKey(flow, principal)
	if err := m.core.Reset(ctx, key); err != nil {
		logger.Warnf("[AccessCtl] 重置登录失败计数失败: connection=%s err=%v", flow.Connection, err)
	}
}

// ProbeChallenge 只读评估 Challenge 当前的失败状态（人机验证 / 锁定）。
func (m *Manager) ProbeChallenge(ctx context.Context, ch *types.Challenge) (Decision, error) {
	rule := config.GetAccessCtlRule(config.ACScopeChallenge, string(ch.ChannelType))
	policy := m.buildFailPolicy(types.ACKeyPrefixChallengeFail+challengeTargetKey(ch), rule)
	if policy == nil {
		return Decision{}, nil
	}
	decision, err := m.core.Probe(ctx, policy)
	if err != nil {
		return Decision{}, errs.Internal(fmt.Errorf("probe challenge access control: %w", err))
	}
	return decision, nil
}

// ProbeChallengeCreate 在下发 Challenge（如发送 OTP）前检查并记录 IP 与 Channel 维度的频率限制。
// 多维度通过单次 ProbeRate 预检，避免后一维度被拒时误扣前一维度配额。
func (m *Manager) ProbeChallengeCreate(ctx context.Context, ch *types.Challenge) (Decision, error) {
	rule := config.GetAccessCtlRule(config.ACScopeChallenge, string(ch.ChannelType))
	var policies []*commonac.Policy[Action]
	if ip := strings.TrimSpace(ch.IP); ip != "" && len(rule.IP) > 0 {
		policies = append(policies, m.core.Policy(types.ACKeyPrefixChallengeIP+kdf.SHA256Hex(ip)).RateLimits(rule.IP))
	}
	channelLimits := ch.Limits
	if len(channelLimits) == 0 {
		channelLimits = rule.Rate
	}
	if len(channelLimits) > 0 {
		policies = append(policies, m.core.Policy(types.ACKeyPrefixChallengeRate+challengeTargetKey(ch)).RateLimits(channelLimits))
	}
	if len(policies) == 0 {
		return Decision{}, nil
	}
	decision, err := m.core.ProbeRate(ctx, policies...)
	if err != nil {
		return Decision{}, errs.Internal(fmt.Errorf("probe challenge creation rate: %w", err))
	}
	return decision, nil
}

// RecordChallengeFailure 记录一次 Challenge 验证失败并评估命中的控制动作。
func (m *Manager) RecordChallengeFailure(ctx context.Context, ch *types.Challenge) (Decision, error) {
	rule := config.GetAccessCtlRule(config.ACScopeChallenge, string(ch.ChannelType))
	policy := m.buildFailPolicy(types.ACKeyPrefixChallengeFail+challengeTargetKey(ch), rule)
	if policy == nil {
		return Decision{}, nil
	}
	decision, err := m.core.Strike(ctx, policy)
	if err != nil {
		return Decision{}, errs.Internal(fmt.Errorf("record challenge failure: %w", err))
	}
	return decision, nil
}

// ResetChallengeFailure 在 Challenge 验证成功后清理失败计数（失败仅告警，不阻断签发）。
func (m *Manager) ResetChallengeFailure(ctx context.Context, ch *types.Challenge) {
	key := types.ACKeyPrefixChallengeFail + challengeTargetKey(ch)
	if err := m.core.Reset(ctx, key); err != nil {
		logger.Warnf("[AccessCtl] 重置 Challenge 失败计数失败: channel_type=%s err=%v", ch.ChannelType, err)
	}
}

func (m *Manager) buildFailPolicy(key string, rule config.AccessCtlRule) *commonac.Policy[Action] {
	if rule.Window <= 0 {
		return nil
	}
	policy := m.core.Policy(key).FailWindow(rule.Window)
	if rule.Captcha >= 0 {
		policy.On(rule.Captcha, Captcha)
	}
	if rule.Lock > 0 {
		policy.On(rule.Lock, RateLimited)
	}
	if len(policy.Rules) == 0 {
		return nil
	}
	return policy
}

func loginAccountKey(flow *types.AuthFlow, principal string) string {
	var clientID string
	if flow.Request != nil {
		clientID = flow.Request.ClientID
	}
	if flow.Connection == idp.TypeUser || flow.Connection == idp.TypeStaff {
		principal = idp.NormalizePasswordPrincipal(principal)
	}
	return clientID + ":" + flow.Connection + ":" + kdf.SHA256Hex(principal)
}

func challengeTargetKey(ch *types.Challenge) string {
	return ch.Audience + ":" + ch.Type + ":" + string(ch.ChannelType) + ":" + kdf.SHA256Hex(ch.Channel)
}

func isCaptchaVerified(flow *types.AuthFlow) bool {
	if flow == nil || flow.ConnectionMap == nil {
		return false
	}
	cfg, ok := flow.ConnectionMap[types.ConnCaptcha]
	return ok && cfg != nil && cfg.Verified
}
