package authorize

// ==================== 单 audience（标准 OAuth2 form 请求）====================

// TokenRequest 标准 OAuth2 Token 请求（application/x-www-form-urlencoded）
type TokenRequest struct {
	GrantType    string `form:"grant_type" binding:"required,oneof=authorization_code refresh_token client_credentials"`
	Code         string `form:"code"`          // authorization_code 时必填
	RedirectURI  string `form:"redirect_uri"`  // authorization_code 时必填
	ClientID     string `form:"client_id"`     // 未使用客户端认证时必填
	CodeVerifier string `form:"code_verifier"` // PKCE 验证器
	RefreshToken string `form:"refresh_token"` // refresh_token grant 时必填
	Audience     string `form:"audience"`      // client_credentials grant 时必填
	Scope        string `form:"scope"`         // client_credentials grant 时可选
}

// TokenResponse 标准 OAuth2 Token 响应（单 audience）
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token,omitempty"`      // scope 包含 openid 时返回
	RefreshToken string `json:"refresh_token,omitempty"` // 只有 offline_access 时返回
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"` // 实际授予的 scope
}

// ClientAuthMethod 标识 Token Endpoint 使用的客户端认证方式。
type ClientAuthMethod string

const (
	ClientAuthMethodNone        ClientAuthMethod = "none"
	ClientAuthMethodSecretBasic ClientAuthMethod = "client_secret_basic"
	ClientAuthMethodCAT         ClientAuthMethod = "cat"
)

// ClientAuthentication 表示一次 Token Endpoint 客户端认证。
// Credential 按 Method 分别承载 client_secret 或 CAT，单次请求只能选择一种方式。
type ClientAuthentication struct {
	Method     ClientAuthMethod
	Credential string
}

// ==================== 多 audience（JSON 请求）====================

// AudienceScope 单个 audience 的 scope 配置
type AudienceScope struct {
	Scope string `json:"scope"`
}

// MultiAudienceTokenRequest JSON Token 请求（支持 authorization_code 与 client_credentials）
// refresh_token 场景下每个 audience 独立刷新，走单 audience 的 TokenRequest
type MultiAudienceTokenRequest struct {
	GrantType    string                    `json:"grant_type" binding:"required,oneof=authorization_code client_credentials"`
	Code         string                    `json:"code,omitempty"`
	RedirectURI  string                    `json:"redirect_uri,omitempty"`
	ClientID     string                    `json:"client_id,omitempty"` // 未使用客户端认证时必填
	CodeVerifier string                    `json:"code_verifier,omitempty"`
	Audience     string                    `json:"audience,omitempty"`  // client_credentials 单 audience
	Scope        string                    `json:"scope,omitempty"`     // client_credentials 单 audience scope
	Audiences    map[string]*AudienceScope `json:"audiences,omitempty"` // 多 audience 映射
}

// GetScope 获取 audience 的 scope
func (a *AudienceScope) GetScope() string {
	if a == nil {
		return ""
	}
	return a.Scope
}

// MultiAudienceTokenResponse 多 audience Token 响应
// key 为 audience（service_id），value 为该 audience 的 token 信息
type MultiAudienceTokenResponse map[string]*TokenResponse

// ==================== 常量 ====================

// GrantType 授权类型
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypeClientCredentials = "client_credentials"
)

// Scope 常量
const (
	ScopeOpenID        = "openid"
	ScopeProfile       = "profile"
	ScopeEmail         = "email"
	ScopePhone         = "phone"
	ScopeOfflineAccess = "offline_access"
)
