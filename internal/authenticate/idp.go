package authenticate

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-json-experiment/json/jsontext"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/errs"
)

// 编译期接口检查
var (
	_ authenticator.Authenticator    = (*IDPAuthenticator)(nil)
	_ authenticator.IdentityResolver = (*IDPAuthenticator)(nil)
)

// IDPAuthenticator IDP 认证器包装器
// 持有 idp.Provider，实现 Authenticator 接口
// 如果底层 Provider 实现了 idp.Exchangeable，则同时实现 ChallengeExchanger
type IDPAuthenticator struct {
	provider idp.Provider
}

// NewIDPAuthenticator 创建 IDP 认证器
func NewIDPAuthenticator(provider idp.Provider) *IDPAuthenticator {
	return &IDPAuthenticator{
		provider: provider,
	}
}

// Type 返回认证器类型标识
func (a *IDPAuthenticator) Type() string {
	return a.provider.Type()
}

// ConnectionType 返回连接类型
func (a *IDPAuthenticator) ConnectionType() types.ConnectionType {
	return types.ConnTypeIDP
}

// Prepare 返回完整配置（含 Type）
func (a *IDPAuthenticator) Prepare() *types.ConnectionConfig {
	cfg := a.provider.Prepare()
	if cfg != nil {
		cfg.Type = types.ConnTypeIDP
	}
	return cfg
}

// Authenticate 执行 IDP 认证（Login 流程）
// params: [proof string, ...extraParams]
func (a *IDPAuthenticator) Authenticate(ctx context.Context, flow *types.AuthFlow, params ...any) (bool, error) {
	if len(params) < 1 {
		return false, autherrors.NewInvalidRequest("proof is required")
	}
	proof, ok := params[0].(string)
	if !ok {
		return false, autherrors.NewInvalidRequest("proof must be a string")
	}

	connection := a.provider.Type()
	userInfo, err := a.provider.Login(ctx, flow, proof, params[1:]...)
	if err != nil {
		if autherrors.Is(err, autherrors.CodeInvalidCredentials) || autherrors.Is(err, autherrors.CodeInvalidToken) {
			return false, err
		}
		return false, fmt.Errorf("idp login: %w", err)
	}

	if userInfo == nil {
		return false, errs.Internal(errors.New("idp login returned nil user info"))
	}

	domain := string(idp.GetDomain(connection))
	identity := userInfo.ToUserIdentity(domain, connection)
	flow.AddIdentity(identity, userInfo)

	if connCfg := flow.GetCurrentConnConfig(); connCfg != nil {
		connCfg.Verified = true
	}

	return true, nil
}

// Resolve 通过 principal 查找用户信息（委托 Provider.Resolve）
// 实现 authenticator.IdentityResolver 接口
func (a *IDPAuthenticator) Resolve(ctx context.Context, principal string) (*models.TUserInfo, error) {
	return a.provider.Resolve(ctx, principal)
}

// Initiate 执行 IDP 认证入口初始化（仅在底层 Provider 实现了 idp.Initiator 时有效）。
func (a *IDPAuthenticator) Initiate(ctx context.Context, flow *types.AuthFlow, params jsontext.Value) (*idp.InitiateResponse, error) {
	initiator, ok := a.provider.(idp.Initiator)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("provider %s does not support initiate", a.provider.Type())
	}
	return initiator.Initiate(ctx, flow, params)
}

// CanInitiate 检查底层 Provider 是否支持认证入口初始化。
func (a *IDPAuthenticator) CanInitiate() bool {
	_, ok := a.provider.(idp.Initiator)
	return ok
}

// SupportedStrategies 返回底层 Provider 声明支持的 strategy 列表；未实现 idp.StrategyProvider 时返回 nil。
func (a *IDPAuthenticator) SupportedStrategies() []string {
	sp, ok := a.provider.(idp.StrategyProvider)
	if !ok {
		return nil
	}
	return sp.Strategies()
}

// ==================== Exchanger 实现（条件） ====================

// Exchange 用平台授权码换取 principal（如小程序 code 换手机号）
// 仅在底层 Provider 实现了 idp.Exchangeable 时有效
func (a *IDPAuthenticator) Exchange(ctx context.Context, code string) (principal string, err error) {
	exchanger, ok := a.provider.(idp.Exchangeable)
	if !ok {
		return "", autherrors.NewInvalidRequestf("provider %s does not support exchange", a.provider.Type())
	}

	result, err := exchanger.Exchange(ctx, code, "")
	if err != nil {
		return "", err
	}

	return result.Value, nil
}

// IsExchangeable 检查底层 Provider 是否支持 Exchange
func (a *IDPAuthenticator) IsExchangeable() bool {
	_, ok := a.provider.(idp.Exchangeable)
	return ok
}
