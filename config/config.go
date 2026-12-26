package config

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"time"

	baseconfig "github.com/heliantheons/common/config"
	"github.com/heliantheons/common/crypto/asymmetric"
	commoneventing "github.com/heliantheons/common/eventing"
	commonnacos "github.com/heliantheons/common/nacos"
)

// Aegis 配置 Key 常量
const (
	// Aegis 基础配置
	DefaultAegisEndpoint         = "https://aegis.heliannuuthus.com"
	DefaultAegisCookieDomain     = "aegis.heliannuuthus.com"
	DefaultAegisCookiePath       = "/"
	DefaultAegisCookieMaxAge     = 600
	DefaultAegisEndpointLogin    = "/login"
	DefaultAegisEndpointConsent  = "/consent"
	DefaultAegisEndpointMFA      = "/mfa"
	DefaultAegisEndpointCallback = "/callback"

	// Cache 默认值
	DefaultAegisCacheSize       = int64(1000)
	DefaultAegisCacheNumCounter = int64(10000)
	DefaultAegisCacheBufferItem = int64(64)
	DefaultAegisCacheTTL        = 2 * time.Minute

	// Redis 缓存过期时间默认值
	DefaultAegisAuthFlowExpiresIn       = 10 * time.Minute
	DefaultAegisAuthFlowMaxLifetime     = 1 * time.Hour
	DefaultAegisAuthCodeExpiresIn       = 5 * time.Minute
	DefaultAegisOAuthStateExpiresIn     = 10 * time.Minute
	DefaultAegisOTPExpiresIn            = 5 * time.Minute
	DefaultAegisChallengeExpiresIn      = 5 * time.Minute
	DefaultAegisTOTPEnrollmentExpiresIn = 5 * time.Minute
	DefaultAegisRefreshTokenExpiresIn   = 7 * 24 * time.Hour
	DefaultAegisPublicKeyCacheMaxAge    = 3 * time.Hour
)

// Cfg 返回 Aegis 配置单例
func Cfg() *baseconfig.Cfg {
	return baseconfig.Aegis()
}

// GetNacosConfig 返回 Aegis 通过官方 Nacos Go SDK v2 接入集群 r-nacos 的配置。
// 当 nacos.server-addr 为空时返回 enabled=false。
func GetNacosConfig() (commonnacos.Config, bool) {
	serverAddr := strings.TrimSpace(Cfg().GetString("nacos.server-addr"))
	if serverAddr == "" {
		return commonnacos.Config{}, false
	}
	dataID := strings.TrimSpace(Cfg().GetString("nacos.data-id"))
	if dataID == "" {
		dataID = "aegis.toml"
	}
	timeout := Cfg().GetDuration("nacos.timeout")
	if timeout <= 0 {
		timeout = commonnacos.DefaultTimeout
	}
	var grpcPort uint64
	if rawPort := Cfg().GetInt("nacos.grpc-port"); rawPort > 0 && rawPort <= 65535 {
		grpcPort = uint64(rawPort)
	}
	return commonnacos.Config{
		ServerAddr:  serverAddr,
		GRPCPort:    grpcPort,
		NamespaceID: Cfg().GetString("nacos.namespace"),
		Group:       Cfg().GetString("nacos.group"),
		DataID:      dataID,
		Format:      Cfg().GetString("nacos.format"),
		Username:    Cfg().GetString("nacos.username"),
		Password:    Cfg().GetString("nacos.password"),
		Timeout:     timeout,
		LogLevel:    Cfg().GetString("nacos.log-level"),
	}, true
}

// Validate 校验 Aegis 所有必需模块的启动配置。
func Validate() error {
	var errs []error
	requiredKeys := []string{
		"redis.url", "aegis.endpoint", "vchan.captcha.turnstile.app_id",
		"vchan.captcha.turnstile.secret", "mfa.webauthn.rp-id",
		"sso.master-key", "opaque.master-key", "iris.audience", "iris.secret-key",
	}
	if !GetEventingConfig().Enabled() {
		requiredKeys = append(requiredKeys, "mail.host", "mail.port", "mail.username", "mail.password")
	}
	for _, key := range requiredKeys {
		if strings.TrimSpace(Cfg().GetString(key)) == "" {
			errs = append(errs, fmt.Errorf("必需配置 %s 未设置", key))
		}
	}
	if len(Cfg().GetStringSlice("mfa.webauthn.rp-origins")) == 0 {
		errs = append(errs, fmt.Errorf("必需配置 mfa.webauthn.rp-origins 未设置"))
	}
	for _, key := range []string{"identity.consumer-idps", "identity.platform-idps"} {
		if len(Cfg().GetStringSlice(key)) == 0 {
			errs = append(errs, fmt.Errorf("必需配置 %s 未设置", key))
		}
	}
	if err := validateHTTPOrigins(); err != nil {
		errs = append(errs, err)
	}
	if _, err := GetSSOMasterKeys(); err != nil {
		errs = append(errs, err)
	}
	if _, err := GetOPAQUEMasterKeyBytes(); err != nil {
		errs = append(errs, err)
	}
	if _, err := GetIrisSecretKeyBytes(); err != nil {
		errs = append(errs, err)
	}
	if _, _, err := GetOIDCSigningKeys(); err != nil {
		errs = append(errs, err)
	}
	if err := validateOIDCIssuer(); err != nil {
		errs = append(errs, err)
	}
	if err := validateEventingConfig(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ==================== 基础配置 ====================

// GetEndpoint 获取 Aegis 服务端点
func GetEndpoint() string {
	endpoint := Cfg().GetString("aegis.endpoint")
	if endpoint == "" {
		return DefaultAegisEndpoint
	}
	return endpoint
}

// GetIssuer 获取 Issuer（endpoint + /api）
func GetIssuer() string {
	return GetEndpoint() + "/api"
}

// GetCORSOrigins 返回服务自身及显式允许的登录前端来源。
func GetCORSOrigins() []string {
	extras := Cfg().GetStringSlice("cors.origins")
	origins := make([]string, 1, len(extras)+1)
	origins[0] = GetEndpoint()
	return append(origins, extras...)
}

func validateHTTPOrigins() error {
	var errs []error
	for _, key := range []string{"aegis.endpoint", "cors.origins"} {
		origins := Cfg().GetStringSlice(key)
		if key == "aegis.endpoint" {
			origins = []string{GetEndpoint()}
		}
		for _, origin := range origins {
			u, err := url.Parse(origin)
			if err != nil || u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Path != "" || strings.ContainsAny(origin, "?#") || strings.Contains(u.Host, "*") {
				errs = append(errs, fmt.Errorf("配置 %s 包含无效可信 origin %q", key, origin))
			}
		}
	}
	return errors.Join(errs...)
}

// ==================== Cookie 配置 ====================

// GetCookieDomain 获取 Cookie 域名
func GetCookieDomain() string {
	domain := Cfg().GetString("aegis.cookie.domain")
	if domain == "" {
		endpoint := GetEndpoint()
		if u, err := url.Parse(endpoint); err == nil {
			return u.Hostname()
		}
		return DefaultAegisCookieDomain
	}
	return domain
}

// GetCookiePath 获取 Cookie 路径
func GetCookiePath() string {
	path := Cfg().GetString("aegis.cookie.path")
	if path == "" {
		return DefaultAegisCookiePath
	}
	return path
}

// GetCookieSecure 获取 Cookie Secure 标志（默认 true，SameSite=None 要求 Secure）
func GetCookieSecure() bool {
	if Cfg().IsSet("aegis.cookie.secure") {
		return Cfg().GetBool("aegis.cookie.secure")
	}
	return true
}

// GetCookieHTTPOnly 获取 Cookie HTTPOnly 标志（默认 true，防止 XSS 读取 session cookie）
func GetCookieHTTPOnly() bool {
	if Cfg().IsSet("aegis.cookie.http-only") {
		return Cfg().GetBool("aegis.cookie.http-only")
	}
	return true
}

// GetCookieMaxAge 获取 Cookie 最大存活时间
func GetCookieMaxAge() int {
	maxAge := Cfg().GetInt("aegis.cookie.max-age")
	if maxAge == 0 {
		return DefaultAegisCookieMaxAge
	}
	return maxAge
}

// ==================== Endpoint 配置 ====================

// GetEndpointLogin 获取登录端点
func GetEndpointLogin() string {
	endpoint := Cfg().GetString("aegis.endpoint/login")
	if endpoint == "" {
		return DefaultAegisEndpointLogin
	}
	return endpoint
}

// GetEndpointConsent 获取授权同意端点
func GetEndpointConsent() string {
	endpoint := Cfg().GetString("aegis.endpoint/consent")
	if endpoint == "" {
		return DefaultAegisEndpointConsent
	}
	return endpoint
}

// GetEndpointMFA 获取 MFA 端点
func GetEndpointMFA() string {
	endpoint := Cfg().GetString("aegis.endpoint/mfa")
	if endpoint == "" {
		return DefaultAegisEndpointMFA
	}
	return endpoint
}

// GetEndpointCallback 获取回调端点
func GetEndpointCallback() string {
	endpoint := Cfg().GetString("aegis.endpoint/callback")
	if endpoint == "" {
		return DefaultAegisEndpointCallback
	}
	return endpoint
}

// GetIDPRedirectURI 获取上游 OAuth Provider 的固定回调地址。
// 回调地址只来自服务端配置，禁止由浏览器请求覆盖。
func GetIDPRedirectURI(connection string) string {
	redirectURI := Cfg().GetString("idps." + connection + ".redirect-uri")
	if redirectURI != "" {
		return redirectURI
	}
	return strings.TrimRight(GetEndpoint(), "/") + "/" + connection + "/callback"
}

// ==================== Cache 配置 ====================

// GetCacheKeyPrefix 获取缓存 key 前缀
func GetCacheKeyPrefix(cacheType string) string {
	if prefix := Cfg().GetString("aegis.cache." + cacheType + ".prefix"); prefix != "" {
		return prefix
	}
	defaultPrefixes := map[string]string{
		"auth_flow":                    "auth:flow:",
		"auth_code":                    "auth:code:",
		"oauth_state":                  "auth:oauth:state:",
		"refresh_token":                "auth:rt:",
		"user_token":                   "auth:user:rt:",
		"otp":                          "auth:otp:",
		"challenge":                    "auth:ch:",
		"challenge_token":              "auth:ch:tok:",
		"opaque_reg":                   "auth:opaque:reg:",
		"opaque_login":                 "auth:opaque:login:",
		"totp_enrollment":              "totp:enrollment:",
		"webauthn-ceremony":            "auth:webauthn:ceremony:",
		"domain":                       "domain:",
		"application":                  "app:",
		"service":                      "svc:",
		"user":                         "user:",
		"idp-key":                      "idp-key:",
		"application-service-relation": "app-svc-rel:",
		"app-service":                  "app-svc:",
		"challenge-config":             "ch-cfg:",
	}
	if prefix, ok := defaultPrefixes[cacheType]; ok {
		return prefix
	}
	return cacheType + ":"
}

// GetCacheSize 获取缓存大小
func GetCacheSize(cacheType string) int64 {
	if val := Cfg().GetInt64("aegis.cache." + cacheType + ".cache-size"); val > 0 {
		return val
	}
	return DefaultAegisCacheSize
}

// GetCacheNumCounters 获取缓存计数器数量
func GetCacheNumCounters(cacheType string) int64 {
	if val := Cfg().GetInt64("aegis.cache." + cacheType + ".num-counters"); val > 0 {
		return val
	}
	return DefaultAegisCacheNumCounter
}

// GetCacheBufferItems 获取缓存缓冲区大小
func GetCacheBufferItems(cacheType string) int64 {
	if val := Cfg().GetInt64("aegis.cache." + cacheType + ".buffer-items"); val > 0 {
		return val
	}
	return DefaultAegisCacheBufferItem
}

// GetCacheTTL 获取本地缓存 TTL
func GetCacheTTL(cacheType string) time.Duration {
	if ttl := Cfg().GetDuration("aegis.cache." + cacheType + ".ttl"); ttl > 0 {
		return ttl
	}
	return DefaultAegisCacheTTL
}

// GetAuthFlowExpiresIn 获取 AuthFlow 过期时间
func GetAuthFlowExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.auth_flow.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisAuthFlowExpiresIn
}

// GetAuthFlowMaxLifetime 获取 AuthFlow 最大生命周期
func GetAuthFlowMaxLifetime() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.auth_flow.max_lifetime"); val > 0 {
		return val
	}
	return DefaultAegisAuthFlowMaxLifetime
}

// GetOAuthStateExpiresIn 获取上游 OAuth state/PKCE transaction 过期时间。
func GetOAuthStateExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.oauth_state.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisOAuthStateExpiresIn
}

// GetAuthCodeExpiresIn 获取 AuthCode 过期时间
func GetAuthCodeExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.auth_code.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisAuthCodeExpiresIn
}

// GetOTPExpiresIn 获取 OTP 过期时间
func GetOTPExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.otp.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisOTPExpiresIn
}

// GetChallengeExpiresIn 获取 Challenge 缓存过期时间
func GetChallengeExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.challenge.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisChallengeExpiresIn
}

func GetTOTPEnrollmentExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.totp_enrollment.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisTOTPEnrollmentExpiresIn
}

// GetRefreshTokenExpiresIn 获取 RefreshToken 过期时间
func GetRefreshTokenExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.refresh_token.expires_in"); val > 0 {
		return val
	}
	return DefaultAegisRefreshTokenExpiresIn
}

// GetPublicKeyCacheMaxAge 获取公钥缓存最大时间
func GetPublicKeyCacheMaxAge() time.Duration {
	if val := Cfg().GetDuration("aegis.cache.public_key.max_age"); val > 0 {
		return val
	}
	return DefaultAegisPublicKeyCacheMaxAge
}

// GetMailConfig 获取邮件配置
func GetMailConfig() *MailConfig {
	c := Cfg()
	provider := c.GetString("mail.provider")
	if provider == "" {
		provider = "qq-exmail"
	}
	host := c.GetString("mail.host")
	port := c.GetInt("mail.port")
	useSSL := c.GetBool("mail.use-ssl")
	if host == "" {
		defaults := getMailProviderDefaults(provider)
		host = defaults.host
		if port == 0 {
			port = defaults.port
		}
		useSSL = defaults.useSSL
	}
	if port == 0 {
		port = 587
	}
	return &MailConfig{
		Provider: provider,
		Host:     host,
		Port:     port,
		UseSSL:   useSSL,
		Username: c.GetString("mail.username"),
		Password: c.GetString("mail.password"),
	}
}

// ==================== Challenge 配置 ====================

// DefaultChallengeBusinessExpiresIn Challenge 业务有效期默认值
const DefaultChallengeBusinessExpiresIn = 5 * time.Minute

// GetChallengeBusinessExpiresIn 获取 Challenge 业务有效期
func GetChallengeBusinessExpiresIn() time.Duration {
	if val := Cfg().GetDuration("aegis.challenge.expires-in"); val > 0 {
		return val
	}
	return DefaultChallengeBusinessExpiresIn
}

// ==================== Access Control 配置 ====================

// AccessCtl 作用域常量。
const (
	ACScopeLogin     = "login"
	ACScopeChallenge = "challenge"
)

// AccessCtl 默认值。
const (
	DefaultACWindow  = 30 * time.Minute
	DefaultACCaptcha = 3 // 失败达到 3 次触发人机验证（0=始终触发，<0=禁用）
	DefaultACLock    = 5 // 失败达到 5 次触发限流锁定（<=0=禁用）
)

// AccessCtlRule 描述一个访问控制作用域（或特定目标覆盖）的完整策略配置。
type AccessCtlRule struct {
	Window  time.Duration  // 失败计数统计窗口
	Captcha int            // 触发人机验证的失败次数阈值（0=始终触发，<0=禁用）
	Lock    int            // 触发限流锁定的失败次数阈值（<=0=禁用）
	Rate    map[string]int // 主体维度请求频率限制（如账号 / channel）
	IP      map[string]int // 客户端 IP 维度请求频率限制
}

// GetAccessCtlRule 读取访问控制策略，优先级：ac.<scope>.<target>.<field> → ac.<scope>.<field> → 内置默认值。
func GetAccessCtlRule(scope, target string) AccessCtlRule {
	cfg := Cfg()
	def := defaultAccessCtlRule(scope, target)
	return AccessCtlRule{
		Window:  getACDuration(cfg, scope, target, "window", def.Window),
		Captcha: getACInt(cfg, scope, target, "captcha", def.Captcha),
		Lock:    getACInt(cfg, scope, target, "lock", def.Lock),
		Rate:    getACLimits(cfg, scope, target, "rate", def.Rate),
		IP:      getACLimits(cfg, scope, target, "ip", def.IP),
	}
}

// GetRetryAfterFromLimits 从限流配置中提取最小窗口时间作为 retry_after
// 比如 {"1m": 1, "1h": 10} 返回 60 秒
func GetRetryAfterFromLimits(limits map[string]int) int {
	minSeconds := 0
	for window := range limits {
		dur, err := time.ParseDuration(window)
		if err != nil {
			continue
		}
		seconds := int(dur.Seconds())
		if minSeconds == 0 || seconds < minSeconds {
			minSeconds = seconds
		}
	}
	if minSeconds == 0 {
		return 60 // 默认 60 秒
	}
	return minSeconds
}

func defaultAccessCtlRule(scope, target string) AccessCtlRule {
	switch scope {
	case ACScopeLogin:
		return AccessCtlRule{
			Window:  DefaultACWindow,
			Captcha: DefaultACCaptcha,
			Lock:    DefaultACLock,
			Rate:    map[string]int{"1m": 10, "1h": 60},
			IP:      map[string]int{"1m": 30, "1h": 300},
		}
	case ACScopeChallenge:
		captcha := DefaultACCaptcha
		switch target {
		case "email-code", "sms-code", "tg-code":
			captcha = 0
		}
		return AccessCtlRule{
			Window:  DefaultACWindow,
			Captcha: captcha,
			Lock:    DefaultACLock,
			Rate:    map[string]int{"1m": 1, "1h": 10, "24h": 20},
			IP:      map[string]int{"1m": 5, "1h": 50},
		}
	default:
		return AccessCtlRule{
			Window:  DefaultACWindow,
			Captcha: DefaultACCaptcha,
			Lock:    DefaultACLock,
		}
	}
}

func getACDuration(cfg *baseconfig.Cfg, scope, target, field string, fallback time.Duration) time.Duration {
	if target != "" {
		if v := cfg.GetDuration("ac." + scope + "." + target + "." + field); v > 0 {
			return v
		}
	}
	if v := cfg.GetDuration("ac." + scope + "." + field); v > 0 {
		return v
	}
	return fallback
}

func getACInt(cfg *baseconfig.Cfg, scope, target, field string, fallback int) int {
	if target != "" {
		key := "ac." + scope + "." + target + "." + field
		if cfg.IsSet(key) {
			return cfg.GetInt(key)
		}
	}
	key := "ac." + scope + "." + field
	if cfg.IsSet(key) {
		return cfg.GetInt(key)
	}
	return fallback
}

func getACLimits(cfg *baseconfig.Cfg, scope, target, field string, fallback map[string]int) map[string]int {
	if target != "" {
		if m := getStringIntMap(cfg, "ac."+scope+"."+target+"."+field); len(m) > 0 {
			return m
		}
	}
	if m := getStringIntMap(cfg, "ac."+scope+"."+field); len(m) > 0 {
		return m
	}
	return maps.Clone(fallback)
}

func getStringIntMap(cfg *baseconfig.Cfg, key string) map[string]int {
	if raw := cfg.GetStringMap(key); len(raw) > 0 {
		return parseIntMap(raw)
	}
	if m, ok := cfg.Get(key).(map[string]int); ok && len(m) > 0 {
		return maps.Clone(m)
	}
	return nil
}

// ==================== SSO 配置 ====================

// SSO 默认值
const (
	DefaultAegisSSOTTL        = 7 * 24 * time.Hour // SSO Token 默认有效期 7 天
	DefaultAegisSSOCookieName = "sso-token"        // SSO Cookie 默认名称
)

// GetSSOMasterKeys 获取 SSO master key 列表（逗号分割，每个为 Base64URL 编码的 48 字节 seed）
// 第一个为当前主密钥，后续为轮换中的旧密钥。未配置时返回 nil, nil。
func GetSSOMasterKeys() ([][]byte, error) {
	secretStr := Cfg().GetString("sso.master-key")
	if secretStr == "" {
		return nil, nil
	}
	parts := strings.Split(secretStr, ",")
	seeds := make([][]byte, 0, len(parts))
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return nil, fmt.Errorf("decode sso master key[%d]: %w", i, err)
		}
		if len(b) != 48 {
			return nil, fmt.Errorf("sso master key[%d] must be 48 bytes, got %d", i, len(b))
		}
		seeds = append(seeds, b)
	}
	if len(seeds) == 0 {
		return nil, nil
	}
	return seeds, nil
}

// GetOPAQUEMasterKeyBytes 获取独立 OPAQUE 主密钥（48 字节 seed: 16-byte salt + 32-byte key）。
// 配置来自 opaque.master-key 或 AEGIS_OPAQUE_MASTER_KEY；不回退到 SSO 密钥。
func GetOPAQUEMasterKeyBytes() ([]byte, error) {
	secretStr := strings.TrimSpace(Cfg().GetString("opaque.master-key"))
	if secretStr == "" {
		return nil, errors.New("opaque.master-key is required")
	}
	b, err := base64.RawURLEncoding.DecodeString(secretStr)
	if err != nil {
		return nil, fmt.Errorf("decode opaque.master-key: %w", err)
	}
	if len(b) != 48 {
		return nil, fmt.Errorf("opaque.master-key must be 48 bytes, got %d", len(b))
	}
	return b, nil
}

// GetSSOTTL 获取 SSO Token 有效期
func GetSSOTTL() time.Duration {
	if val := Cfg().GetDuration("sso.ttl"); val > 0 {
		return val
	}
	return DefaultAegisSSOTTL
}

// GetSSOCookieName 获取 SSO Cookie 名称
func GetSSOCookieName() string {
	if name := Cfg().GetString("sso.cookie-name"); name != "" {
		return name
	}
	return DefaultAegisSSOCookieName
}

// GetSSOCookieMaxAge 获取 SSO Cookie MaxAge（秒），与 SSO TTL 保持一致
func GetSSOCookieMaxAge() int {
	return int(GetSSOTTL().Seconds())
}

// ==================== Secret 配置 ====================

// GetSecret 获取 audience 对应的 secret（Base64URL 编码的 32 字节密钥）
func GetSecret(audience string) string {
	return Cfg().GetString("aegis.secrets." + audience)
}

// GetSecretBytes 获取 audience 对应的 secret（解码后的 32 字节密钥）
func GetSecretBytes(audience string) ([]byte, error) {
	secretStr := GetSecret(audience)
	if secretStr == "" {
		return nil, fmt.Errorf("audience %s 的 secret 不存在", audience)
	}
	secretBytes, err := base64.RawURLEncoding.DecodeString(secretStr)
	if err != nil {
		return nil, fmt.Errorf("解码 audience %s 的 secret 失败: %w", audience, err)
	}
	return secretBytes, nil
}

// ==================== Iris 配置 ====================

// GetIrisAudience 获取 Iris 服务 audience（用于 /user 路由 token 验证）
func GetIrisAudience() string {
	audience := Cfg().GetString("iris.audience")
	if audience == "" {
		return "iris"
	}
	return audience
}

// GetIrisSecretKey 获取 Iris 服务解密密钥（原始字符串）
func GetIrisSecretKey() string {
	return Cfg().GetString("iris.secret-key")
}

// GetIrisSecretKeyBytes 获取 Iris 服务密钥（48 字节 seed: 16-byte salt + 32-byte key）
func GetIrisSecretKeyBytes() ([]byte, error) {
	secretStr := GetIrisSecretKey()
	if secretStr == "" {
		return nil, fmt.Errorf("iris.secret-key 未配置")
	}
	secretBytes, err := base64.RawURLEncoding.DecodeString(secretStr)
	if err != nil {
		return nil, fmt.Errorf("解码 iris.secret-key 失败: %w", err)
	}
	if len(secretBytes) != 48 {
		return nil, fmt.Errorf("iris.secret-key 长度错误: 期望 48 字节 seed, 实际 %d 字节", len(secretBytes))
	}
	return secretBytes, nil
}

// ==================== Mail 配置 ====================

// MailConfig 邮件配置
type MailConfig struct {
	Provider string
	Host     string
	Port     int
	UseSSL   bool
	Username string
	Password string
}

// ==================== Eventing 配置 ====================

// Eventing 默认配置
const (
	DefaultEventingSource   = "aegis"
	DefaultEventingAudience = "keryx"
	DefaultEventingClientID = "aegis"
)

// GetEventingConfig 获取领域事件发布配置（[eventing] endpoint / source / timeout）
func GetEventingConfig() commoneventing.Config {
	return commoneventing.LoadConfig(Cfg(), DefaultEventingSource)
}

// GetEventingAudience 获取事件网关 SAT 目标 audience（默认 keryx）
func GetEventingAudience() string {
	if aud := strings.TrimSpace(Cfg().GetString("eventing.audience")); aud != "" {
		return aud
	}
	return DefaultEventingAudience
}

// GetEventingClientID 获取事件网关 SAT 签发 client_id（默认 aegis）
func GetEventingClientID() string {
	if id := strings.TrimSpace(Cfg().GetString("eventing.client-id")); id != "" {
		return id
	}
	return DefaultEventingClientID
}

// GetEventingSealKeys 获取按 channel_type 配置的接收方 X25519 密封公钥（格式 kid:base64url_pub）。
// 支持在 config.toml 中配置 [eventing.seal-keys]（例如 "email-code" = "mail-2026-01:..."），
// 以及环境变量覆盖 AEGIS_EVENTING_EMAIL_CODE_SEAL_KEY。
func GetEventingSealKeys() map[string]string {
	result := make(map[string]string)
	for k, v := range Cfg().GetStringMapString("eventing.seal-keys") {
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if key != "" && val != "" {
			result[key] = val
		}
	}
	if envEmailKey := strings.TrimSpace(Cfg().GetString("eventing.email-code-seal-key")); envEmailKey != "" {
		result["email-code"] = envEmailKey
	}
	return result
}

func validateEventingConfig() error {
	cfg := GetEventingConfig()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if !cfg.Enabled() {
		return nil
	}
	sealKeys := GetEventingSealKeys()
	if _, ok := sealKeys["email-code"]; !ok {
		return errors.New("启用 eventing 时必须配置 email-code 密封公钥（eventing.seal-keys.email-code 或 AEGIS_EVENTING_EMAIL_CODE_SEAL_KEY）")
	}
	for chType, spec := range sealKeys {
		if _, err := asymmetric.NewHPKESealerFromSpec(hpke.DHKEM(ecdh.X25519()), spec); err != nil {
			return fmt.Errorf("eventing.seal-keys.%s 配置无效: %w", chType, err)
		}
	}
	return nil
}

// mailProviderDefaults 邮件服务商默认配置
type mailProviderDefaults struct {
	host   string
	port   int
	useSSL bool
}

// getMailProviderDefaults 根据服务商获取默认配置
func getMailProviderDefaults(provider string) mailProviderDefaults {
	defaults := map[string]mailProviderDefaults{
		"qq-exmail": {host: "smtp.exmail.qq.com", port: 465, useSSL: true},
		"qq":        {host: "smtp.qq.com", port: 465, useSSL: true},
		"163":       {host: "smtp.163.com", port: 465, useSSL: true},
		"gmail":     {host: "smtp.gmail.com", port: 587, useSSL: false},
		"outlook":   {host: "smtp.office365.com", port: 587, useSSL: false},
		"aliyun":    {host: "smtp.mxhichina.com", port: 465, useSSL: true},
	}
	if d, ok := defaults[provider]; ok {
		return d
	}
	return mailProviderDefaults{port: 587}
}

// parseIntMap 解析 map[string]interface{} 为 map[string]int
func parseIntMap(raw map[string]interface{}) map[string]int {
	result := make(map[string]int, len(raw))
	for k, v := range raw {
		switch n := v.(type) {
		case int64:
			result[k] = int(n)
		case float64:
			result[k] = int(n)
		case int:
			result[k] = n
		}
	}
	return result
}
