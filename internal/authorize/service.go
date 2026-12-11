package authorize

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-json-experiment/json"

	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/token"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/async"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/logger"
)

// Service 授权服务
type Service struct {
	cache    *cache.Manager
	hermes   *hermes.Client
	userSvc  *user.Service
	tokenSvc *token.Service
	pool     *async.Pool

	// 配置
	authCodeExpiresIn time.Duration
}

func defaultDuration(val, def time.Duration) time.Duration {
	if val == 0 {
		return def
	}
	return val
}

// ==================== 辅助函数 ====================

// verifyCodeChallenge 验证 PKCE
func verifyCodeChallenge(method, challenge, verifier string) bool {
	if verifier == "" {
		return false
	}

	switch method {
	case "S256":
		hash := sha256.Sum256([]byte(verifier))
		computed := base64.RawURLEncoding.EncodeToString(hash[:])
		return computed == challenge
	default:
		return false
	}
}

// parseScopeSet 解析 scope 为集合
func parseScopeSet(scope string) map[string]bool {
	set := make(map[string]bool)
	for _, s := range strings.Fields(scope) {
		set[s] = true
	}
	return set
}

// uintSecToDuration 将秒数转为 time.Duration，避免 uint→int64 溢出（G115）
func uintSecToDuration(sec uint) time.Duration {
	const maxSec = 1e9 // 约 31 年，足够覆盖应用配置
	if sec > maxSec {
		sec = maxSec
	}
	return time.Duration(int64(sec)) * time.Second
}

// generateRefreshTokenValue 生成 refresh token 值
func generateRefreshTokenValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate refresh token value: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// NewService 创建授权服务
func NewService(
	cache *cache.Manager,
	hermesClient *hermes.Client,
	userSvc *user.Service,
	tokenSvc *token.Service,
	pool *async.Pool,
	authCodeExpiresIn time.Duration,
) *Service {
	return &Service{
		cache:             cache,
		hermes:            hermesClient,
		userSvc:           userSvc,
		tokenSvc:          tokenSvc,
		pool:              pool,
		authCodeExpiresIn: defaultDuration(authCodeExpiresIn, 5*time.Minute),
	}
}

// ==================== 授权准备 ====================

// CheckIdentityRequirements 检查服务的身份要求
// 返回 nil 表示满足要求或无限制
func (s *Service) CheckIdentityRequirements(ctx context.Context, flow *types.AuthFlow) error {
	if flow.User == nil {
		return autherrors.NewFlowInvalid("user not set in flow")
	}
	requiredIdentities := requiredIdentityTypes(flow)
	if len(requiredIdentities) == 0 {
		return nil
	}

	userIdentities, err := s.userSvc.GetIdentityTypes(ctx, flow.User.OpenID)
	if err != nil {
		logger.Warnf("[Authorize] 获取用户身份失败: %v", err)
		return fmt.Errorf("check identity requirements: %w", err)
	}

	existingSet := make(map[string]bool, len(userIdentities))
	for _, id := range userIdentities {
		existingSet[id] = true
	}
	var missing []string
	for _, req := range requiredIdentities {
		if !existingSet[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		logger.Infof("[Authorize] 用户 %s 缺少必要身份: %v", flow.User.OpenID, missing)
		return autherrors.NewIdentityRequired(missing)
	}

	return nil
}

func requiredIdentityTypes(flow *types.AuthFlow) []string {
	services := flow.Services
	if len(services) == 0 && flow.Service != nil {
		services = []models.Service{*flow.Service}
	}

	requiredSet := make(map[string]struct{})
	for i := range services {
		for _, identityType := range services[i].GetRequiredIdentities() {
			requiredSet[identityType] = struct{}{}
		}
	}

	required := make([]string, 0, len(requiredSet))
	for identityType := range requiredSet {
		required = append(required, identityType)
	}
	slices.Sort(required)
	return required
}

// ComputeGrantedScopes 计算授权的 scope 交集
// openid scope 遵循 OIDC 规范：客户端请求时才授予，不强制注入
func (s *Service) ComputeGrantedScopes(flow *types.AuthFlow) ([]string, error) {
	connectionConfig := flow.ConnectionMap[flow.Connection]
	if connectionConfig == nil {
		return nil, fmt.Errorf("connection %s not found in flow", flow.Connection)
	}

	requestedScopes := helpers.ParseScopes(strings.Join(flow.Request.Scope, " "))

	allowedScopes := s.getAllowedScopes(flow)

	grantedScopes := helpers.ScopeIntersection(requestedScopes, allowedScopes)

	logger.Debugf("[Authorize] Scope 计算结果 - Requested: %q, Allowed: %q, Granted: %q", requestedScopes, allowedScopes, grantedScopes)

	if len(grantedScopes) == 0 {
		logger.Warnf("[Authorize] 没有有效的 scope - Requested: %v, Allowed: %v", requestedScopes, allowedScopes)
	}

	return grantedScopes, nil
}

// GenerateAuthCode 生成授权码并将终态 AuthFlow 直接持久化到 auth_code:{code}，同时清理登录态 auth_flow:{flowID}。
func (s *Service) GenerateAuthCode(ctx context.Context, flow *types.AuthFlow) error {
	prevState, prevExpiresAt := flow.State, flow.ExpiresAt
	code := types.GenerateAuthorizationCode()
	flow.SetCompleted(code, s.authCodeExpiresIn)

	data, err := json.Marshal(flow)
	if err != nil {
		flow.State, flow.ExpiresAt, flow.AuthCode = prevState, prevExpiresAt, nil
		return fmt.Errorf("marshal auth flow failed: %w", err)
	}
	if err := s.cache.SetAuthCode(ctx, code, data, s.authCodeExpiresIn); err != nil {
		flow.State, flow.ExpiresAt, flow.AuthCode = prevState, prevExpiresAt, nil
		return fmt.Errorf("save auth code failed: %w", err)
	}
	if err := s.cache.DeleteAuthFlow(ctx, flow.ID); err != nil {
		logger.Warnf("[Authorize] 清理登录态 flow 失败 - FlowID: %s, Error: %v", flow.ID, err)
	}

	logger.Infof("[Authorize] 生成授权码 - FlowID: %s, Code: %s...", flow.ID, code[:8])
	return nil
}

// ==================== Token 交换 ====================

// ExchangeToken 单 audience 授权码换取 Token
func (s *Service) ExchangeToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	switch req.GrantType {
	case GrantTypeAuthorizationCode:
		return s.exchangeAuthorizationCode(ctx, req)
	case GrantTypeRefreshToken:
		return s.refreshToken(ctx, req)
	default:
		return nil, autherrors.NewInvalidRequestf("unsupported grant type: %s", req.GrantType)
	}
}

// AuthenticateClient 校验 Token Endpoint 的 OAuth 客户端身份并返回已认证的应用。
// 没有应用 seed 的客户端视为公开客户端；存在 seed 的客户端必须使用 client secret 或 CAT 认证。
func (s *Service) AuthenticateClient(
	ctx context.Context,
	clientID string,
	authentication ClientAuthentication,
) (*cache.ApplicationWithKey, error) {
	if authentication.Method == ClientAuthMethodCAT {
		resolvedClientID, err := s.authenticateCAT(ctx, clientID, authentication.Credential)
		if err != nil {
			return nil, err
		}
		clientID = resolvedClientID
	}

	if clientID == "" {
		return nil, autherrors.NewInvalidClient("client authentication failed")
	}

	app, err := s.cache.GetApplication(ctx, clientID)
	if err != nil {
		logger.Warnf("[Token] 加载客户端失败 - client_id: %s, error: %v", clientID, err)
		if errs.IsKind(err, errs.KindNotFound) {
			return nil, autherrors.NewInvalidClient("client authentication failed")
		}
		return nil, err
	}

	confidential := len(app.ClientSecretVerifiers) > 0
	if !confidential {
		if authentication.Method != ClientAuthMethodNone {
			return nil, autherrors.NewInvalidClient("client authentication failed")
		}
		return app, nil
	}

	switch authentication.Method {
	case ClientAuthMethodCAT:
		return app, nil
	case ClientAuthMethodSecretBasic:
		if authentication.Credential == "" {
			return nil, autherrors.NewInvalidClient("client authentication failed")
		}
		if !clientSecretMatches(app.ClientSecretVerifiers, authentication.Credential) {
			return nil, autherrors.NewInvalidClient("client authentication failed")
		}
		return app, nil
	default:
		return nil, autherrors.NewInvalidClient("client authentication required")
	}
}

func clientSecretMatches(verifiers [][sha256.Size]byte, clientSecret string) bool {
	actual := sha256.Sum256([]byte(clientSecret))
	matched := 0
	for _, expected := range verifiers {
		matched |= subtle.ConstantTimeCompare(actual[:], expected[:])
	}
	return matched == 1
}

// ExchangeAuthCodeForm 授权码交换（form 请求，单/多 audience 由 flow 决定）
// 单 audience 返回扁平 TokenResponse，多 audience 返回 keyed MultiAudienceTokenResponse
func (s *Service) ExchangeAuthCodeForm(ctx context.Context, req *TokenRequest) (any, error) {
	flow, err := s.resolveAuthCodeFlow(ctx, req)
	if err != nil {
		return nil, err
	}

	if len(flow.Request.Audiences) > 0 {
		return s.exchangeMultiAudienceAuthCode(ctx, flow)
	}

	return s.generateTokens(ctx, flow)
}

// ==================== 多 Audience Token 交换 ====================

// ExchangeMultiAudienceToken 多 audience token 交换（仅 authorization_code）
// refresh_token 场景下每个 audience 独立刷新，走单 audience 的 ExchangeToken
func (s *Service) ExchangeMultiAudienceToken(ctx context.Context, req *MultiAudienceTokenRequest) (MultiAudienceTokenResponse, error) {
	switch req.GrantType {
	case GrantTypeAuthorizationCode:
		if strings.TrimSpace(req.Code) == "" {
			return nil, autherrors.NewInvalidRequest("code is required")
		}
		return s.exchangeMultiAudienceAuthorizationCode(ctx, req)
	default:
		return nil, autherrors.NewInvalidRequestf("unsupported grant type for multi-audience: %s (use single-audience refresh_token instead)", req.GrantType)
	}
}

// ==================== Client Credentials (SAT) ====================

// ExchangeClientCredentials 为已认证的机密应用签发单 audience 服务访问令牌（SAT）。
func (s *Service) ExchangeClientCredentials(
	ctx context.Context,
	app *models.Application,
	audience, scope string,
) (*TokenResponse, error) {
	aud := strings.TrimSpace(audience)
	if app == nil || aud == "" {
		return nil, autherrors.NewInvalidRequest("audience is required")
	}
	allowedSet, err := s.allowedServiceSet(ctx, app.AppID)
	if err != nil {
		return nil, err
	}
	if !allowedSet[aud] {
		return nil, autherrors.NewAccessDeniedf("application %s has no access to service %s", app.AppID, aud)
	}
	return s.issueServiceAccessToken(ctx, app, aud, scope)
}

// ExchangeMultiAudienceClientCredentials 为已认证的机密应用批量签发多个 audience 的 SAT。
func (s *Service) ExchangeMultiAudienceClientCredentials(
	ctx context.Context,
	app *models.Application,
	audiences map[string]*AudienceScope,
) (MultiAudienceTokenResponse, error) {
	if app == nil || len(audiences) == 0 {
		return nil, autherrors.NewInvalidRequest("audiences is required")
	}
	allowedSet, err := s.allowedServiceSet(ctx, app.AppID)
	if err != nil {
		return nil, err
	}
	resp := make(MultiAudienceTokenResponse, len(audiences))
	for rawAud, audScope := range audiences {
		aud := strings.TrimSpace(rawAud)
		if aud == "" {
			return nil, autherrors.NewInvalidRequest("audience must not be empty")
		}
		if !allowedSet[aud] {
			return nil, autherrors.NewAccessDeniedf("application %s has no access to service %s", app.AppID, aud)
		}
		tokenResp, err := s.issueServiceAccessToken(ctx, app, aud, audScope.GetScope())
		if err != nil {
			return nil, err
		}
		resp[aud] = tokenResp
	}
	return resp, nil
}

// ==================== 关系检查 ====================

// CheckRelation 检查用户是否具有指定的关系
func (s *Service) CheckRelations(ctx context.Context, serviceID, subjectID string, relations []string, objectType, objectID string) (map[string]bool, error) {
	rels, err := s.hermes.ListRelationships(ctx, serviceID, types.SubjectTypeUser, subjectID)
	if err != nil {
		return nil, err
	}

	results := make(map[string]bool, len(relations))
	for _, r := range relations {
		results[r] = false
	}

	for _, rel := range rels {
		if objectType != "*" && rel.ObjectType != objectType && rel.ObjectType != "*" {
			continue
		}
		if objectID != "*" && rel.ObjectID != objectID && rel.ObjectID != "*" {
			continue
		}
		for _, r := range relations {
			if rel.Relation == r || rel.Relation == "*" {
				results[r] = true
			}
		}
	}

	return results, nil
}

// ==================== Public Keys ====================

// PublicKeyInfo 公钥信息
type PublicKeyInfo struct {
	Version   string `json:"version"`    // PASETO 版本（v4）
	Purpose   string `json:"purpose"`    // 用途（public）
	PublicKey string `json:"public_key"` // Base64 编码的公钥
}

// PublicKeysResponse PASETO 公钥响应（支持密钥轮换）
type PublicKeysResponse struct {
	Main PublicKeyInfo   `json:"main"` // 当前主密钥（用于签发新 token）
	Keys []PublicKeyInfo `json:"keys"` // 所有有效公钥（包括主密钥和轮换中的旧密钥，用于验证）
}

// GetPublicKey 获取公钥（根据 client_id 返回其所属域的所有有效公钥）
func (s *Service) GetPublicKey(ctx context.Context, clientID string) (*PublicKeysResponse, error) {
	app, err := s.cache.GetApplication(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}

	domain, err := s.cache.GetDomain(ctx, app.DomainID)
	if err != nil {
		return nil, fmt.Errorf("domain not found: %w", err)
	}

	main := PublicKeyInfo{
		Version:   tokendef.PasetoVersion,
		Purpose:   tokendef.PasetoPurpose,
		PublicKey: base64.StdEncoding.EncodeToString(domain.Keys.Main.PublicKey),
	}

	keyInfos := make([]PublicKeyInfo, 0, len(domain.Keys.Keys))
	for _, k := range domain.Keys.Keys {
		keyInfos = append(keyInfos, PublicKeyInfo{
			Version:   tokendef.PasetoVersion,
			Purpose:   tokendef.PasetoPurpose,
			PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey),
		})
	}

	return &PublicKeysResponse{
		Main: main,
		Keys: keyInfos,
	}, nil
}

// GetRefreshToken 查询 Refresh Token 元数据。
func (s *Service) GetRefreshToken(ctx context.Context, raw string) (*cache.RefreshToken, error) {
	return s.cache.GetRefreshToken(ctx, raw)
}

// RevokeRefreshToken 撤销单个 Refresh Token。
func (s *Service) RevokeRefreshToken(ctx context.Context, raw string) error {
	return s.cache.DelRefreshToken(ctx, raw)
}

// RevokeUserRefreshTokens 撤销用户全部 Refresh Token。
func (s *Service) RevokeUserRefreshTokens(ctx context.Context, openID string) error {
	return s.cache.DelUserRefreshTokens(ctx, openID)
}

func (s *Service) allowedServiceSet(ctx context.Context, appID string) (map[string]bool, error) {
	relations, err := s.cache.GetAppServiceRelations(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("check relation: %w", err)
	}
	allowedSet := make(map[string]bool, len(relations))
	for _, rel := range relations {
		allowedSet[rel.ServiceID] = true
	}
	return allowedSet, nil
}

func (s *Service) issueServiceAccessToken(
	ctx context.Context,
	app *models.Application,
	audience, rawScope string,
) (*TokenResponse, error) {
	svc, err := s.cache.GetService(ctx, audience)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			return nil, autherrors.NewInvalidRequestf("service %s not found", audience)
		}
		return nil, err
	}
	if svc.AccessTokenExpiresIn == 0 {
		return nil, autherrors.NewInvalidRequestf("access_token_expires_in not configured for service %s", svc.ServiceID)
	}
	accessExpiresIn := uintSecToDuration(svc.AccessTokenExpiresIn)
	normalizedScope := strings.Join(helpers.ParseScopes(rawScope), " ")

	sat := token.NewClaimsBuilder().
		Issuer(s.tokenSvc.GetIssuer()).
		ClientID(app.AppID).
		Audience(svc.ServiceID).
		ExpiresIn(accessExpiresIn).
		Build(token.NewServiceAccessTokenBuilder().Scope(normalizedScope))

	accessToken, err := s.tokenSvc.Issue(ctx, sat)
	if err != nil {
		return nil, fmt.Errorf("issue service access token failed: %w", err)
	}
	return &TokenResponse{
		AccessToken: accessToken,
		TokenType:   tokendef.TokenTypeBearer,
		ExpiresIn:   int(accessExpiresIn.Seconds()),
		Scope:       normalizedScope,
	}, nil
}

func (s *Service) authenticateCAT(ctx context.Context, requestedClientID, credential string) (string, error) {
	if credential == "" {
		return "", autherrors.NewInvalidClient("client authentication failed")
	}
	verified, err := s.tokenSvc.Verify(ctx, credential)
	if err != nil {
		return "", autherrors.NewInvalidClient("client authentication failed")
	}
	clientToken, ok := verified.(*tokendef.ClientToken)
	if !ok {
		return "", autherrors.NewInvalidClient("client authentication failed")
	}
	return resolveCATClientID(requestedClientID, clientToken)
}

func resolveCATClientID(requestedClientID string, clientToken *tokendef.ClientToken) (string, error) {
	clientID := clientToken.ClientID()
	if clientID == "" || clientToken.Issuer() != clientID || clientToken.Audience() != "aegis" {
		return "", autherrors.NewInvalidClient("client authentication failed")
	}
	if requestedClientID != "" && requestedClientID != clientID {
		return "", autherrors.NewInvalidClient("client_id mismatch")
	}
	return clientID, nil
}

func (s *Service) consumeAuthCodeFlow(ctx context.Context, code string) (*types.AuthFlow, error) {
	flowData, err := s.cache.ConsumeAuthCode(ctx, code)
	if err != nil {
		desc := "invalid authorization code"
		if errors.Is(err, cache.ErrAuthCodeNotFound) {
			desc = "authorization code not found or already used"
		}
		logger.Warnf("[Token] 阶段1 失败 - %s: %v", desc, err)
		return nil, autherrors.NewInvalidGrant(desc)
	}

	var flow types.AuthFlow
	if err := json.Unmarshal(flowData, &flow); err != nil {
		return nil, fmt.Errorf("unmarshal flow failed: %w", err)
	}
	if flow.IsExpired() {
		logger.Warnf("[Token] 阶段1 失败 - authorization code expired, FlowID: %s, ExpiresAt: %v", flow.ID, flow.ExpiresAt)
		return nil, autherrors.NewInvalidGrant("authorization code expired")
	}

	return &flow, nil
}

func (s *Service) resolveAuthCodeFlow(ctx context.Context, req *TokenRequest) (*types.AuthFlow, error) {
	flow, err := s.consumeAuthCodeFlow(ctx, req.Code)
	if err != nil {
		return nil, err
	}

	if req.ClientID != flow.Request.ClientID {
		return nil, autherrors.NewInvalidGrant("client_id mismatch")
	}
	if req.RedirectURI != flow.Request.RedirectURI {
		return nil, autherrors.NewInvalidGrant("redirect_uri mismatch")
	}
	if !verifyCodeChallenge(flow.Request.CodeChallengeMethod, flow.Request.CodeChallenge, req.CodeVerifier) {
		return nil, autherrors.NewInvalidGrant("invalid code verifier")
	}

	return flow, nil
}

func (s *Service) exchangeMultiAudienceAuthCode(ctx context.Context, flow *types.AuthFlow) (MultiAudienceTokenResponse, error) {
	if flow.User == nil || flow.User.OpenID == "" {
		return nil, errs.Internal(errors.New("failed to resolve user subject"))
	}
	audiences, err := resolveAudiences(nil, flow.Request.Audiences)
	if err != nil {
		return nil, err
	}
	resp, err := s.generateMultiAudienceTokens(ctx, flow, audiences)
	if err != nil {
		return nil, err
	}
	if helpers.ContainsScope(flow.GrantedScopes, ScopeOpenID) {
		idTokenStr, err := s.generateIDToken(ctx, flow)
		if err != nil {
			return nil, err
		}
		for _, tokenResp := range resp {
			tokenResp.IDToken = idTokenStr
		}
	}
	return resp, nil
}

func (s *Service) exchangeAuthorizationCode(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	logger.Infof("[Token] 阶段1: 消费授权码 - client_id: %s", req.ClientID)

	flow, err := s.resolveAuthCodeFlow(ctx, req)
	if err != nil {
		return nil, err
	}

	return s.generateTokens(ctx, flow)
}

func (s *Service) refreshToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	now := time.Now()
	rt, err := s.loadValidRefreshToken(ctx, req.RefreshToken, req.ClientID, now)
	if err != nil {
		return nil, err
	}

	scope, err := resolveRefreshScope(rt.Scope, req.Scope)
	if err != nil {
		return nil, err
	}

	user, app, svc, err := s.loadRefreshEntities(ctx, rt)
	if err != nil {
		return nil, err
	}
	if err := s.extendRefreshToken(ctx, rt, &app.Application, now); err != nil {
		return nil, err
	}

	// 生成新的 access token；scope 包含 openid 时同步刷新 id_token（OIDC Core 12.2）
	tokenResp, err := s.generateAccessToken(ctx, &app.Application, &svc.Service, user, rt.OpenID, scope)
	if err != nil {
		return nil, err
	}
	if parseScopeSet(scope)[ScopeOpenID] {
		idTokenStr, err := s.issueIDToken(ctx, &app.Application, user, scope, "")
		if err != nil {
			return nil, err
		}
		tokenResp.IDToken = idTokenStr
	}
	tokenResp.RefreshToken = rt.Token
	return tokenResp, nil
}

func (s *Service) loadValidRefreshToken(ctx context.Context, rawToken, clientID string, now time.Time) (*cache.RefreshToken, error) {
	rt, err := s.cache.GetRefreshToken(ctx, rawToken)
	if err != nil {
		return nil, autherrors.NewInvalidGrant("invalid refresh token")
	}
	if clientID != rt.ClientID {
		return nil, autherrors.NewInvalidGrant("client_id mismatch")
	}
	if rt.MaxExpiresAt != nil && now.After(*rt.MaxExpiresAt) {
		return nil, autherrors.NewInvalidGrant("refresh token expired (absolute)")
	}
	if now.After(rt.ExpiresAt) {
		return nil, autherrors.NewInvalidGrant("refresh token expired (sliding)")
	}
	return rt, nil
}

func (s *Service) loadRefreshEntities(
	ctx context.Context,
	rt *cache.RefreshToken,
) (*models.UserWithDecrypted, *cache.ApplicationWithKey, *cache.ServiceWithKey, error) {
	user, err := s.userSvc.GetUser(ctx, rt.OpenID)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			return nil, nil, nil, autherrors.NewInvalidGrant("user not found")
		}
		return nil, nil, nil, fmt.Errorf("load refresh user: %w", err)
	}
	if !user.IsActive() {
		return nil, nil, nil, autherrors.NewInvalidGrant("user is disabled")
	}

	app, err := s.cache.GetApplication(ctx, rt.ClientID)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			return nil, nil, nil, autherrors.NewInvalidGrant("application not found")
		}
		return nil, nil, nil, fmt.Errorf("load refresh application: %w", err)
	}

	allowedSet, err := s.allowedServiceSet(ctx, rt.ClientID)
	if err != nil {
		return nil, nil, nil, err
	}
	if !allowedSet[rt.Audience] {
		return nil, nil, nil, autherrors.NewInvalidGrant("application is no longer authorized for service")
	}

	svc, err := s.cache.GetService(ctx, rt.Audience)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			return nil, nil, nil, autherrors.NewInvalidGrant("service not found")
		}
		return nil, nil, nil, fmt.Errorf("load refresh service: %w", err)
	}
	return user, app, svc, nil
}

func (s *Service) extendRefreshToken(ctx context.Context, rt *cache.RefreshToken, app *models.Application, now time.Time) error {
	sliding := uintSecToDuration(app.RefreshTokenExpiresIn)
	if sliding <= 0 {
		return nil
	}
	newExpiresAt := now.Add(sliding)
	if rt.MaxExpiresAt != nil && newExpiresAt.After(*rt.MaxExpiresAt) {
		newExpiresAt = *rt.MaxExpiresAt
	}
	rt.ExpiresAt = newExpiresAt
	if err := s.cache.SetRefreshToken(ctx, rt); err != nil {
		return fmt.Errorf("extend refresh token: %w", err)
	}
	return nil
}

func resolveRefreshScope(grantedScope, requestedScope string) (string, error) {
	if strings.TrimSpace(requestedScope) == "" {
		return grantedScope, nil
	}
	requested := helpers.ParseScopes(requestedScope)
	if len(requested) == 0 {
		return grantedScope, nil
	}
	granted := parseScopeSet(grantedScope)
	for _, sc := range requested {
		if !granted[sc] {
			return "", autherrors.NewInvalidScope("requested scope exceeds granted scope")
		}
	}
	return strings.Join(requested, " "), nil
}

// generateTokens 生成 token（用于授权码交换）
func (s *Service) generateTokens(ctx context.Context, flow *types.AuthFlow) (*TokenResponse, error) {
	scope := strings.Join(flow.GrantedScopes, " ")

	if flow.User == nil || flow.User.OpenID == "" {
		return nil, errs.Internal(errors.New("failed to resolve user subject"))
	}

	// 签发 access token
	tokenResp, err := s.generateAccessToken(ctx, flow.Application, flow.Service, flow.User, flow.User.OpenID, scope)
	if err != nil {
		return nil, err
	}

	// scope 包含 openid 时签发 id_token
	if helpers.ContainsScope(flow.GrantedScopes, ScopeOpenID) {
		logger.Infof("[Authorize] 签发 id_token - FlowID: %s, Sub: %s, GrantedScopes: %v", flow.ID, flow.User.OpenID, flow.GrantedScopes)
		idTokenStr, err := s.generateIDToken(ctx, flow)
		if err != nil {
			return nil, err
		}
		tokenResp.IDToken = idTokenStr
	} else {
		logger.Infof("[Authorize] 跳过 id_token 签发（scope 不含 openid） - FlowID: %s, GrantedScopes: %v", flow.ID, flow.GrantedScopes)
	}

	// 如果 scope 包含 offline_access，生成 refresh token
	if helpers.ContainsScope(flow.GrantedScopes, ScopeOfflineAccess) {
		rt, err := s.createRefreshToken(ctx, flow, scope)
		if err != nil {
			return nil, err
		}
		tokenResp.RefreshToken = rt.Token
	}

	return tokenResp, nil
}

func (s *Service) generateAccessToken(
	ctx context.Context,
	app *models.Application,
	svc *models.Service,
	user *models.UserWithDecrypted,
	sub string,
	scope string,
) (*TokenResponse, error) {
	if svc.AccessTokenExpiresIn == 0 {
		return nil, autherrors.NewInvalidRequestf("access_token_expires_in not configured for service %s", svc.ServiceID)
	}
	accessExpiresIn := time.Duration(svc.AccessTokenExpiresIn) * time.Second

	// 构建 UAT，用户信息根据 granted scope 过滤
	scopes := parseScopeSet(scope)
	uatBuilder := token.NewUserAccessTokenBuilder().
		Scope(scope).
		OpenID(sub)

	if scopes[ScopeProfile] {
		uatBuilder.Nickname(user.GetNickname()).Picture(user.GetPicture())
	}
	if scopes[ScopeEmail] {
		uatBuilder.Email(user.GetEmail())
	}
	if scopes[ScopePhone] {
		uatBuilder.Phone(user.GetPhone())
	}

	uat := token.NewClaimsBuilder().
		Issuer(s.tokenSvc.GetIssuer()).
		ClientID(app.AppID).
		Audience(svc.ServiceID).
		ExpiresIn(accessExpiresIn).
		Build(uatBuilder)

	accessToken, err := s.tokenSvc.Issue(ctx, uat)
	if err != nil {
		return nil, fmt.Errorf("issue token failed: %w", err)
	}

	return &TokenResponse{
		AccessToken: accessToken,
		TokenType:   tokendef.TokenTypeBearer,
		ExpiresIn:   int(accessExpiresIn.Seconds()),
		Scope:       scope,
	}, nil
}

// generateIDToken 使用独立的 OIDC JWT 签发路径，aud 为登录客户端。
func (s *Service) generateIDToken(ctx context.Context, flow *types.AuthFlow) (string, error) {
	return s.issueIDToken(ctx, flow.Application, flow.User, strings.Join(flow.GrantedScopes, " "), flow.Request.Nonce)
}

func (s *Service) issueIDToken(
	ctx context.Context,
	app *models.Application,
	user *models.UserWithDecrypted,
	scope string,
	nonce string,
) (string, error) {
	idTokenExpiresIn := uintSecToDuration(app.IDTokenExpiresIn)
	if idTokenExpiresIn == 0 {
		idTokenExpiresIn = 24 * time.Hour
	}
	claims := token.NewIDTokenClaims(user.OpenID, app.AppID, idTokenExpiresIn)
	claims.Nonce = nonce
	scopes := parseScopeSet(scope)
	if scopes[ScopeProfile] {
		claims.Nickname = user.GetNickname()
		claims.Picture = user.GetPicture()
	}
	if scopes[ScopeEmail] {
		claims.Email = user.GetEmail()
	}
	if scopes[ScopePhone] {
		claims.PhoneNumber = user.GetPhone()
	}
	return s.tokenSvc.IssueIDToken(ctx, claims)
}

func (s *Service) createRefreshToken(ctx context.Context, flow *types.AuthFlow, scope string) (*cache.RefreshToken, error) {
	if flow.Application.RefreshTokenExpiresIn == 0 {
		return nil, autherrors.NewInvalidRequestf("refresh_token_expires_in not configured for application %s", flow.Application.AppID)
	}
	refreshExpiresIn := uintSecToDuration(flow.Application.RefreshTokenExpiresIn)
	absoluteExpiresIn := uintSecToDuration(flow.Application.RefreshTokenAbsoluteExpiresIn)

	// 异步清理旧的 refresh token
	openid, clientID := flow.User.OpenID, flow.Application.AppID
	s.pool.GoWithContext(ctx, func(ctx context.Context) {
		s.cleanupOldRefreshTokens(ctx, openid, clientID)
	})

	tokenValue, err := generateRefreshTokenValue()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	now := time.Now()
	rt := &cache.RefreshToken{
		Token:     tokenValue,
		OpenID:    flow.User.OpenID,
		ClientID:  flow.Application.AppID,
		Audience:  flow.Service.ServiceID,
		Scope:     scope,
		ExpiresAt: now.Add(refreshExpiresIn),
		CreatedAt: now,
	}
	if absoluteExpiresIn > 0 {
		maxAt := now.Add(absoluteExpiresIn)
		rt.MaxExpiresAt = &maxAt
	}

	if err := s.cache.SetRefreshToken(ctx, rt); err != nil {
		return nil, fmt.Errorf("save refresh token failed: %w", err)
	}

	return rt, nil
}

func (s *Service) cleanupOldRefreshTokens(ctx context.Context, openid, clientID string) {
	maxTokens := config.Cfg().GetInt("aegis.max-refresh-token")
	if maxTokens <= 0 {
		maxTokens = 10
	}

	tokens, err := s.cache.ListRefreshTokens(ctx, openid, clientID)
	if err != nil {
		return
	}

	if len(tokens) >= maxTokens {
		for i := maxTokens - 1; i < len(tokens); i++ {
			if err := s.cache.DelRefreshToken(ctx, tokens[i].Token); err != nil {
				// 记录错误但不中断流程
				logger.Warnf("revoke refresh token failed: %v", err)
			}
		}
	}
}

func (s *Service) exchangeMultiAudienceAuthorizationCode(ctx context.Context, req *MultiAudienceTokenRequest) (MultiAudienceTokenResponse, error) {
	logger.Infof("[Token] 阶段1: 消费授权码(多audience) - client_id: %s", req.ClientID)

	flow, err := s.consumeAuthCodeFlow(ctx, req.Code)
	if err != nil {
		return nil, err
	}

	logger.Infof("[Token] 阶段2: 校验 client_id, redirect_uri, code_verifier - FlowID: %s", flow.ID)

	if err := validateMultiAudienceExchange(req, flow); err != nil {
		logger.Warnf("[Token] 阶段2 失败(多audience): %v", err)
		return nil, err
	}

	audiences, err := resolveAudiences(req.Audiences, flow.Request.Audiences)
	if err != nil {
		return nil, err
	}

	resp, err := s.generateMultiAudienceTokens(ctx, flow, audiences)
	if err != nil {
		return nil, err
	}

	if helpers.ContainsScope(flow.GrantedScopes, ScopeOpenID) {
		idTokenStr, err := s.generateIDToken(ctx, flow)
		if err != nil {
			return nil, err
		}
		for _, tokenResp := range resp {
			tokenResp.IDToken = idTokenStr
		}
	}

	return resp, nil
}

// validateMultiAudienceExchange 校验多 audience 交换请求的 client_id、redirect_uri、PKCE、用户
func validateMultiAudienceExchange(req *MultiAudienceTokenRequest, flow *types.AuthFlow) error {
	if req.ClientID != flow.Request.ClientID {
		return autherrors.NewInvalidGrant("client_id mismatch")
	}
	if req.RedirectURI != "" && req.RedirectURI != flow.Request.RedirectURI {
		return autherrors.NewInvalidGrant("redirect_uri mismatch")
	}
	if !verifyCodeChallenge(flow.Request.CodeChallengeMethod, flow.Request.CodeChallenge, req.CodeVerifier) {
		return autherrors.NewInvalidGrant("invalid code verifier")
	}
	if flow.User == nil || flow.User.OpenID == "" {
		return errs.Internal(errors.New("failed to resolve user subject"))
	}
	return nil
}

// resolveAudiences 从 flow 或请求中解析 audiences（flow 优先）
func resolveAudiences(reqAudiences map[string]*AudienceScope, flowAudiences map[string]*types.RequestAudienceScope) (map[string]*AudienceScope, error) {
	audiences := reqAudiences
	if len(flowAudiences) > 0 {
		audiences = make(map[string]*AudienceScope, len(flowAudiences))
		for aud, ras := range flowAudiences {
			scope := ""
			if ras != nil {
				scope = ras.Scope
			}
			audiences[aud] = &AudienceScope{Scope: scope}
		}
	}
	if len(audiences) == 0 {
		return nil, autherrors.NewInvalidRequest("no audiences specified")
	}
	return audiences, nil
}

// generateMultiAudienceTokens 为多个 audience 生成独立的 token
func (s *Service) generateMultiAudienceTokens(
	ctx context.Context, flow *types.AuthFlow, audiences map[string]*AudienceScope,
) (MultiAudienceTokenResponse, error) {
	resp := make(MultiAudienceTokenResponse, len(audiences))

	relations, err := s.cache.GetAppServiceRelations(ctx, flow.Application.AppID)
	if err != nil {
		return nil, fmt.Errorf("check relation: %w", err)
	}
	allowedSet := make(map[string]bool, len(relations))
	for _, rel := range relations {
		allowedSet[rel.ServiceID] = true
	}

	for audience, audienceScope := range audiences {
		if !allowedSet[audience] {
			return nil, autherrors.NewAccessDeniedf("application %s has no access to service %s", flow.Application.AppID, audience)
		}

		svc, err := s.cache.GetService(ctx, audience)
		if err != nil {
			if errs.IsKind(err, errs.KindNotFound) {
				return nil, autherrors.NewServiceNotFoundf("service not found: %s", audience)
			}
			return nil, err
		}

		scope := strings.TrimSpace(audienceScope.GetScope())
		if scope == "" {
			scope = strings.Join(flow.GrantedScopes, " ")
		}

		// 签发 access token
		tokenResp, err := s.generateAccessToken(ctx, flow.Application, &svc.Service, flow.User, flow.User.OpenID, scope)
		if err != nil {
			return nil, fmt.Errorf("generate token for audience %s: %w", audience, err)
		}

		// 如果 scope 包含 offline_access，签发独立的 refresh token
		scopes := strings.Fields(scope)
		if helpers.ContainsScope(scopes, ScopeOfflineAccess) {
			rtValue, err := s.createRefreshTokenForAudience(ctx, flow.User.OpenID, flow.Application, &svc.Service, scope)
			if err != nil {
				return nil, fmt.Errorf("create refresh token for audience %s: %w", audience, err)
			}
			tokenResp.RefreshToken = rtValue
		}

		resp[audience] = tokenResp
	}

	return resp, nil
}

// createRefreshTokenForAudience 为指定 audience 创建 refresh token（应用控制 refresh_token 有效期）
func (s *Service) createRefreshTokenForAudience(
	ctx context.Context, openID string, app *models.Application, svc *models.Service, scope string,
) (string, error) {
	if app.RefreshTokenExpiresIn == 0 {
		return "", autherrors.NewInvalidRequestf("refresh_token_expires_in not configured for application %s", app.AppID)
	}
	refreshExpiresIn := uintSecToDuration(app.RefreshTokenExpiresIn)
	absoluteExpiresIn := uintSecToDuration(app.RefreshTokenAbsoluteExpiresIn)

	s.pool.GoWithContext(ctx, func(ctx context.Context) {
		s.cleanupOldRefreshTokens(ctx, openID, app.AppID)
	})

	tokenValue, err := generateRefreshTokenValue()
	if err != nil {
		return "", fmt.Errorf("generate refresh token: %w", err)
	}

	now := time.Now()
	rt := &cache.RefreshToken{
		Token:     tokenValue,
		OpenID:    openID,
		ClientID:  app.AppID,
		Audience:  svc.ServiceID,
		Scope:     scope,
		ExpiresAt: now.Add(refreshExpiresIn),
		CreatedAt: now,
	}
	if absoluteExpiresIn > 0 {
		maxAt := now.Add(absoluteExpiresIn)
		rt.MaxExpiresAt = &maxAt
	}

	if err := s.cache.SetRefreshToken(ctx, rt); err != nil {
		return "", fmt.Errorf("save refresh token failed: %w", err)
	}

	return rt.Token, nil
}

// getAllowedScopes 获取允许的 scope
// scope 由 aegis 统一控制，默认允许所有标准 scope
func (s *Service) getAllowedScopes(_ *types.AuthFlow) []string {
	// TODO: 可以从应用配置或服务配置中读取
	// 目前默认允许所有标准 scope
	return []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopePhone, ScopeOfflineAccess}
}
