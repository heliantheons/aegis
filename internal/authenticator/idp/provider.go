package idp

import (
	"context"

	"github.com/go-json-experiment/json/jsontext"

	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
)

// Provider IDP 提供者接口
type Provider interface {
	// Type 返回 IDP 类型标识
	Type() string

	// Login 执行登录认证
	// flow: 当前认证流程上下文（由会话边界加载并保证非空且有效，可只读访问 ID、Request、ConnectionMap、Extra 等）
	// proof: 认证凭证（OAuth code / password / OTP code / WebAuthn assertion）
	// params: 调用方按需平铺传入的附加参数（如 principal、strategy）
	// 返回: 第三方 IDP 用户信息的通用模型
	Login(ctx context.Context, flow *types.AuthFlow, proof string, params ...any) (*models.TUserInfo, error)

	// Resolve 通过 principal 查找用户信息（不验证凭证）
	// 用于 delegate 验证成功后，填充被委托 IDP 的身份信息
	Resolve(ctx context.Context, principal string) (*models.TUserInfo, error)

	// FetchAdditionalInfo 补充获取用户信息（手机号、邮箱等）
	// infoType: "phone", "email", "realname" 等
	// params: 通用参数，不同 IDP 需要不同参数
	FetchAdditionalInfo(ctx context.Context, infoType string, params ...any) (*AdditionalInfo, error)

	// Prepare 准备前端所需的公开配置（不含密钥）
	// 返回 ConnectionConfig，包含 connection 标识和可选的 identifier（如 client_id）
	Prepare() *types.ConnectionConfig
}

// Initiator 可初始化接口（可选能力）
// 部分 IDP（如 OAuth、Passkey、密码登录）需要在登录前初始化前置交互，
// 实现此接口后，IDPAuthenticator 才能响应 Initiate 调用。
// flow 由会话边界加载并保证非空且有效，当前策略通过 flow.GetExtra(types.ExtraKeyStrategy) 读取。
type Initiator interface {
	Initiate(ctx context.Context, flow *types.AuthFlow, params jsontext.Value) (*InitiateResponse, error)
}

// LoginPrincipal returns the principal passed as the first extra login param.
func LoginPrincipal(params ...any) (string, bool) {
	if len(params) < 1 {
		return "", false
	}
	principal, ok := params[0].(string)
	return principal, ok && principal != ""
}

// LoginStrategy returns the strategy passed as the second extra login param.
func LoginStrategy(params ...any) string {
	if len(params) < 2 {
		return ""
	}
	strategy, ok := params[1].(string)
	if !ok {
		return ""
	}
	return strategy
}

// InitiateResponse IDP 认证入口响应。
type InitiateResponse struct {
	Location string `json:"location,omitempty"`
	Options  any    `json:"options,omitempty"`
}

// AdditionalInfo 补充信息结果
type AdditionalInfo struct {
	Type  string         `json:"type"`            // "phone", "email" 等
	Value string         `json:"value"`           // 具体值
	Extra map[string]any `json:"extra,omitempty"` // 额外数据
}

// Exchangeable 可交换接口（可选能力）
// 部分 IDP（如小程序）支持用外部凭证直接换取结果（如手机号），
// 实现此接口后，IDPAuthenticator 会自动获得 ChallengeExchanger 能力
type Exchangeable interface {
	// Exchange 用外部凭证换取结果
	// proof: 外部凭证（如小程序手机号授权 code）
	// params: 额外参数
	Exchange(ctx context.Context, proof string, params ...any) (*ExchangeResult, error)
}

// ExchangeResult Exchange 方法的返回结果
type ExchangeResult struct {
	Value string         `json:"value"`           // 交换得到的值（如手机号）
	Extra map[string]any `json:"extra,omitempty"` // 额外数据
}
