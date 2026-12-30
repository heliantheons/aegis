package authenticate

import (
	"context"
	"fmt"
	"strings"

	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/factor"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/logger"
)

// ChallengeTokenVerifier challenge-token 验证能力接口
type ChallengeTokenVerifier interface {
	Verify(ctx context.Context, tokenString string) (tokendef.Token, error)
}

var (
	_ authenticator.Authenticator     = (*FactorAuthenticator)(nil)
	_ authenticator.ChallengeVerifier = (*FactorAuthenticator)(nil)
)

// FactorAuthenticator 认证因子认证器包装器
// 持有 factor.Provider，同时实现 Authenticator + ChallengeVerifier
//
// Login 阶段（Authenticate）：统一验证 challenge-token，不走 provider.Verify。
// Challenge 阶段（Initiate / Verify）：委托 provider 处理。
type FactorAuthenticator struct {
	provider      factor.Provider
	tokenVerifier ChallengeTokenVerifier
}

// NewFactorAuthenticator 创建认证因子认证器
func NewFactorAuthenticator(provider factor.Provider, tokenVerifier ChallengeTokenVerifier) *FactorAuthenticator {
	return &FactorAuthenticator{
		provider:      provider,
		tokenVerifier: tokenVerifier,
	}
}

// Type 返回认证器类型标识
func (a *FactorAuthenticator) Type() string {
	return a.provider.Type()
}

// ConnectionType 返回连接类型
func (a *FactorAuthenticator) ConnectionType() types.ConnectionType {
	return types.ConnTypeFactor
}

// Prepare 返回完整配置（含 Type）
func (a *FactorAuthenticator) Prepare() *types.ConnectionConfig {
	cfg := a.provider.Prepare()
	if cfg != nil {
		cfg.Type = types.ConnTypeFactor
	}
	return cfg
}

// Authenticate 验证 challenge-token（Login 流程）
// Login 阶段提交 factor connection 时，proof 只能是 challenge-token。
// 校验规则：
//  1. token 签名和有效期有效
//  2. token 类型为 ChallengeToken
//  3. token.typ 以 "{delegatingIDP}:" 为前缀（如 staff:verify），确保 challenge 与主身份绑定
func (a *FactorAuthenticator) Authenticate(ctx context.Context, flow *types.AuthFlow, params ...any) error {
	if len(params) < 1 {
		return autherrors.NewInvalidRequest("challenge token is required")
	}
	proof, ok := params[0].(string)
	if !ok || proof == "" {
		return autherrors.NewInvalidRequest("challenge token must be a non-empty string")
	}

	t, err := a.tokenVerifier.Verify(ctx, proof)
	if err != nil {
		logger.Errorf("[Factor] challenge-token 验证失败 - Factor: %s, Error: %v, ProofLen: %d", a.Type(), err, len(proof))
		return autherrors.NewInvalidCredentials("invalid challenge token")
	}

	ct, ok := t.(*tokendef.ChallengeToken)
	if !ok {
		return autherrors.NewInvalidCredentials("proof is not a challenge token")
	}

	if ct.Channel() != types.ChannelType(a.Type()) {
		return autherrors.NewInvalidRequestf("challenge token channel %q does not match factor %q", ct.Channel(), a.Type())
	}

	delegatingIDP := findDelegatingIDP(flow, a.Type())
	if delegatingIDP == "" {
		return autherrors.NewInvalidRequest("factor is not a delegate of any IDP")
	}

	expectedPrefix := delegatingIDP + ":"
	if !strings.HasPrefix(ct.GetType(), expectedPrefix) {
		return autherrors.NewInvalidRequestf("challenge token type %q is not valid for IDP %q", ct.GetType(), delegatingIDP)
	}

	// 通过 IDP Provider 查找用户信息并填充 identity
	principal := ct.Subject()
	idpAuth, ok := authenticator.GlobalRegistry().Get(delegatingIDP)
	if !ok {
		return errs.Internal(fmt.Errorf("delegating IDP %q not registered", delegatingIDP))
	}
	resolver, ok := idpAuth.(authenticator.IdentityResolver)
	if !ok {
		return errs.Internal(fmt.Errorf("delegating IDP %q does not support identity resolve", delegatingIDP))
	}
	userInfo, err := resolver.Resolve(ctx, principal)
	if err != nil {
		logger.Errorf("[Factor] IDP 用户查找失败 - Factor: %s, IDP: %s, Principal: %s, Error: %v", a.Type(), delegatingIDP, principal, err)
		return autherrors.NewInvalidCredentials("failed to resolve user for delegate")
	}

	domain := flow.Application.DomainID
	identity := userInfo.ToUserIdentity(domain, delegatingIDP)
	flow.AddIdentity(identity, userInfo)

	if connCfg := flow.GetCurrentConnConfig(); connCfg != nil {
		connCfg.Verified = true
	}
	if idpCfg, ok := flow.ConnectionMap[delegatingIDP]; ok {
		idpCfg.Verified = true
	}

	logger.Infof("[Factor] challenge-token 验证通过 - Factor: %s, IDP: %s, Type: %s, Principal: %s", a.Type(), delegatingIDP, ct.GetType(), principal)
	return nil
}

// ==================== ChallengeVerifier 实现 ====================

// Initiate 执行 Challenge 初始化副作用（委托 factor.Provider.Initiate）
func (a *FactorAuthenticator) Initiate(ctx context.Context, challenge *types.Challenge) error {
	return a.provider.Initiate(ctx, challenge)
}

// Verify 验证 Challenge proof（委托 factor.Provider.Verify）
func (a *FactorAuthenticator) Verify(ctx context.Context, challenge *types.Challenge, proof string) error {
	return a.provider.Verify(ctx, challenge, proof)
}

// findDelegatingIDP 查找 ConnectionMap 中哪个 IDP 的 Delegate 列表包含指定 connection
func findDelegatingIDP(flow *types.AuthFlow, connection string) string {
	for name, cfg := range flow.ConnectionMap {
		if cfg.Type != types.ConnTypeIDP {
			continue
		}
		for _, d := range cfg.Delegate {
			if d == connection {
				return name
			}
		}
	}
	return ""
}
