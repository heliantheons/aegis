package auth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"

	aegisguard "github.com/heliantheons/aegis-go/guard"
	pkgtoken "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticate"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authorize"
	"github.com/heliantheons/aegis/internal/challenge"
	"github.com/heliantheons/aegis/internal/events"
	"github.com/heliantheons/aegis/internal/provision"
	"github.com/heliantheons/aegis/internal/token"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/aegis/middleware"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/profile"
	"github.com/heliantheons/common/async"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/logger"
)

// ==================== Handler 定义 ====================

// Handler 认证处理器（编排层）
type Handler struct {
	authenticateSvc *authenticate.Service
	authorizeSvc    *authorize.Service
	challengeSvc    *challenge.Service
	userSvc         *user.Service
	provisionSvc    *provision.Service
	tokenSvc        *token.Service
	profileHandler  *profile.Handler
	pool            *async.Pool
	events          events.Publisher
}

// NewHandler 创建认证处理器
func NewHandler(
	authenticateSvc *authenticate.Service,
	authorizeSvc *authorize.Service,
	challengeSvc *challenge.Service,
	userSvc *user.Service,
	provisionSvc *provision.Service,
	tokenSvc *token.Service,
	profileHandler *profile.Handler,
	pool *async.Pool,
) *Handler {
	return &Handler{
		authenticateSvc: authenticateSvc,
		authorizeSvc:    authorizeSvc,
		challengeSvc:    challengeSvc,
		userSvc:         userSvc,
		provisionSvc:    provisionSvc,
		tokenSvc:        tokenSvc,
		profileHandler:  profileHandler,
		pool:            pool,
		events:          events.NewNoopPublisher(),
	}
}

// Profile 返回用户信息处理器
func (h *Handler) Profile() *profile.Handler {
	return h.profileHandler
}

// SetEventPublisher 配置领域事件发布器（传入 nil 时退回空实现）
func (h *Handler) SetEventPublisher(publisher events.Publisher) {
	if publisher == nil {
		h.events = events.NewNoopPublisher()
		return
	}
	h.events = publisher
}

// RequireClientAuth 要求客户端认证（验证 CT）。
func (h *Handler) RequireClientAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, err := h.clientTokenFromRequest(c)
		if err != nil {
			c.Header("WWW-Authenticate", pkgtoken.TokenTypeBearer+` error="invalid_token"`)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":             "invalid_token",
				"error_description": err.Error(),
			})
			return
		}

		c.Set("client_claims", claims)
		c.Next()
	}
}

// GetClientClaims 从上下文获取客户端信息。
func GetClientClaims(c *gin.Context) *pkgtoken.ClientToken {
	if claims, exists := c.Get("client_claims"); exists {
		if ct, ok := claims.(*pkgtoken.ClientToken); ok {
			return ct
		}
	}
	return nil
}

// ==================== 公开方法（按认证流程顺序） ====================

// --- 认证会话 ---

// Authorize POST /api/authorize，创建认证会话。
func (h *Handler) Authorize(c *gin.Context) {
	req := new(types.AuthRequest)
	if err := bindAuthorizeBody(c, req); err != nil {
		h.respondAuthorizeError(c, err)
		return
	}
	ctx := c.Request.Context()
	flow, err := h.prepareAuthorization(ctx, req)
	if err != nil {
		h.respondAuthorizeError(c, err)
		return
	}
	if !req.Prompt.Contains(types.PromptLogin) {
		if raw := getSSOCookie(c); raw != "" {
			if sso, err := h.verifySSOToken(ctx, raw); err != nil {
				clearSSOCookie(c)
			} else {
				flow.SSO = sso.GetIdentities()
				h.restoreSSO(ctx, flow)
			}
		}
	}
	if flow.State == types.FlowStateAuthenticated {
		if err := h.authorizeAndGenerateCode(ctx, flow); err != nil {
			h.respondAuthorizeError(c, err)
			return
		}
	}
	if flow.State != types.FlowStateCompleted {
		if err := h.authenticateSvc.SaveFlow(ctx, flow); err != nil {
			h.respondAuthorizeError(c, fmt.Errorf("save flow: %w", err))
			return
		}
	}
	h.respondAuthorize(c, flow)
}

// --- 上下文查询 ---

// GetContext GET /api/context
// 获取当前认证流程的应用和服务信息
func (h *Handler) GetContext(c *gin.Context) {
	// 从 Cookie 获取 flowID
	flowID := getAuthSessionCookie(c)
	if flowID == "" {
		h.errorResponse(c, autherrors.NewFlowNotFound("missing session"))
		return
	}

	// 获取 AuthFlow（内部会续期内存中的 ExpiresAt）
	flow := h.authenticateSvc.GetAndValidateFlow(c.Request.Context(), flowID)
	if flow.Failed() {
		h.flowErrorResponse(c, flow)
		return
	}

	// 持久化续期后的 Flow 到 Redis
	if err := h.authenticateSvc.SaveFlow(c.Request.Context(), flow); err != nil {
		logger.Errorf("[Handler] GetContext 保存续期 Flow 失败 - FlowID: %s, Error: %v", flowID, err)
	}

	// 为 auth-session cookie 续期
	setAuthSessionCookie(c, flowID)

	c.JSON(http.StatusOK, buildAuthContext(flow))
}

// GetConnections GET /api/connections
// 获取可用的 Connection 配置（按类型分类：idp, vchan, factor）
func (h *Handler) GetConnections(c *gin.Context) {
	// 从 Cookie 获取 flowID
	flowID := getAuthSessionCookie(c)
	if flowID == "" {
		h.errorResponse(c, autherrors.NewFlowNotFound("missing session"))
		return
	}

	// 获取 AuthFlow（内部会续期内存中的 ExpiresAt）
	flow := h.authenticateSvc.GetAndValidateFlow(c.Request.Context(), flowID)
	if flow.Failed() {
		h.flowErrorResponse(c, flow)
		return
	}

	// 持久化续期后的 Flow 到 Redis
	if err := h.authenticateSvc.SaveFlow(c.Request.Context(), flow); err != nil {
		logger.Errorf("[Handler] GetConnections 保存续期 Flow 失败 - FlowID: %s, Error: %v", flowID, err)
	}

	// 获取可用的 ConnectionsMap
	c.JSON(http.StatusOK, flow.GetAvailableConnections())
}

// --- 登录 ---

// Login POST /api/login
func (h *Handler) Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	ctx := helpers.WithRemoteIP(c.Request.Context(), c.ClientIP())
	flow, err := h.loadFlow(ctx, getAuthSessionCookie(c))
	if err != nil {
		h.respondFlowError(c, flow, err)
		return
	}
	defer h.saveFlow(ctx, flow)
	if !authenticator.GlobalRegistry().Has(req.Connection) {
		h.errorResponse(c, autherrors.NewInvalidRequestf("unsupported connection: %s", req.Connection))
		return
	}
	flow.SetConnection(req.Connection)
	flow.SetExtra(types.ExtraKeyStrategy, req.Strategy)
	passed, err := h.authenticateFlow(ctx, flow, &req)
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	if !passed {
		h.respondFlow(c, flow, false)
		return
	}
	if err := h.resolveUser(ctx, flow); err != nil {
		h.errorResponse(c, err)
		return
	}
	if flow.IdentifiedUser() {
		h.respondFlow(c, flow, false)
		return
	}
	if err := h.authorizeAndGenerateCode(ctx, flow); err != nil {
		h.errorResponse(c, err)
		return
	}
	h.respondFlow(c, flow, false)
}

// --- IDP authentication entry ---

type idpInitiator interface {
	Initiate(ctx context.Context, initiation *idp.InitiateContext, strategy string) (*idp.InitiateResponse, error)
}

// IDPs POST /api/idps
func (h *Handler) IDPs(c *gin.Context) {
	var req IDPInitiateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	ctx := helpers.WithRemoteIP(c.Request.Context(), c.ClientIP())
	flow, err := h.loadFlow(ctx, getAuthSessionCookie(c))
	if err != nil {
		h.respondFlowError(c, flow, err)
		return
	}
	defer h.saveFlow(ctx, flow)
	if err := ensureIDPEnabled(flow, req.Connection); err != nil {
		h.errorResponse(c, err)
		return
	}
	flow.SetConnection(req.Connection)
	flow.SetExtra(types.ExtraKeyStrategy, req.Strategy)
	if len(unmetRequirements(flow)) > 0 {
		h.respondFlow(c, flow, false)
		return
	}
	initiation, providerURL, err := h.initiateIDP(ctx, flow, &req)
	if errors.Is(err, aegisac.ErrCaptchaRequired) {
		h.respondFlow(c, flow, false)
		return
	}
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	if providerURL != "" {
		actionRedirect(c, providerURL)
		return
	}
	c.JSON(http.StatusOK, initiation)
}

// OAuthCallback 消费一次性上游交易并推进认证流程。
func (h *Handler) OAuthCallback(c *gin.Context) {
	ctx := helpers.WithRemoteIP(c.Request.Context(), c.ClientIP())
	connection := c.Param("connection")
	flowID := getAuthSessionCookie(c)
	transaction, err := h.consumeOAuthCallbackTransaction(ctx, connection, flowID, c.Query("state"))
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	flow, err := h.loadFlow(ctx, flowID)
	if err != nil {
		h.respondFlowError(c, flow, err)
		return
	}
	defer h.saveFlow(ctx, flow)
	if err := ensureIDPEnabled(flow, connection); err != nil {
		h.errorResponse(c, err)
		return
	}
	if c.Query("error") != "" {
		browserRedirect(c, oauthErrorURL("access_denied"))
		return
	}
	code := c.Query("code")
	if code == "" {
		h.errorResponse(c, autherrors.NewInvalidRequest("authorization code is required"))
		return
	}
	flow.SetConnection(connection)
	flow.SetExtra(types.ExtraKeyOAuthRedirectURI, transaction.RedirectURI)
	flow.SetExtra(types.ExtraKeyOAuthCodeVerifier, transaction.CodeVerifier)
	passed, err := h.authenticateFlow(ctx, flow, &LoginRequest{Connection: connection, Proof: code})
	if err != nil {
		browserRedirect(c, oauthErrorURL("provider_failed"))
		return
	}
	if !passed {
		h.respondFlow(c, flow, true)
		return
	}
	if err := h.resolveUser(ctx, flow); err != nil {
		h.errorResponse(c, err)
		return
	}
	if flow.IdentifiedUser() {
		h.respondFlow(c, flow, true)
		return
	}
	if err := h.authorizeAndGenerateCode(ctx, flow); err != nil {
		h.errorResponse(c, err)
		return
	}
	h.respondFlow(c, flow, true)
}

// --- Challenge ---

// InitiateChallenge POST /api/challenge
// channel_type 支持 Exchanger → exchange 路径（code → principal → ChallengeToken）
// 否则走标准 initiate 路径（query setting → create challenge → prerequisite → send OTP）
func (h *Handler) InitiateChallenge(c *gin.Context) {
	var req challenge.InitiateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	logger.Infof("[发起 Challenge] 请求: %+v", req)

	ctx := helpers.WithRemoteIP(c.Request.Context(), c.ClientIP())

	if h.challengeSvc.CanExchange(req.ChannelType) {
		h.handleExchange(c, ctx, &req)
		return
	}

	// 1. 获取 ServiceChallengeSetting
	setting, err := h.challengeSvc.GetServiceChallengeSetting(ctx, req.Audience, req.Type)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			h.errorResponse(c, autherrors.NewInvalidRequestf("challenge type %q is not configured for service %s", req.Type, req.Audience))
			return
		}
		h.errorResponse(c, err)
		return
	}

	// 2. 创建 Challenge（携带 Limits 和 IP）
	ch := req.NewChallenge(setting, c.ClientIP())

	// 3. 访问控制预检（锁定返回 429，命中人机验证则挂载 captcha 前置条件）
	decision, err := h.challengeSvc.Probe(ctx, ch)
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	if decision.Has(aegisac.RateLimited) {
		h.errorResponse(c, autherrors.NewTooManyRequests(decision.RetryAfter))
		return
	}
	if decision.Has(aegisac.Captcha) {
		if err := h.challengeSvc.RequireCaptcha(ch); err != nil {
			h.errorResponse(c, err)
			return
		}
		if err := h.challengeSvc.Save(ctx, ch); err != nil {
			h.errorResponse(c, err)
			return
		}
		c.JSON(http.StatusOK, &challenge.InitiateResponse{
			ChallengeID: ch.ID,
			Required:    ch.Required,
		})
		return
	}

	// 4. initiate challenge (限流 + send OTP, etc.) → save
	if err := h.initiateChallenge(ctx, ch); err != nil {
		h.errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, &challenge.InitiateResponse{
		ChallengeID: ch.ID,
		RetryAfter:  ch.RetryAfter,
		Options:     challengeOptions(ch),
	})
}

// ContinueChallenge POST /api/challenge/:cid
// Flow: load → prerequisite / main verify → issue token
func (h *Handler) ContinueChallenge(c *gin.Context) {
	challengeID := c.Param("cid")
	if challengeID == "" {
		h.errorResponse(c, autherrors.NewInvalidRequest("challenge_id is required"))
		return
	}

	var req challenge.VerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	ctx := helpers.WithRemoteIP(c.Request.Context(), c.ClientIP())

	// 1. load Challenge
	ch, err := h.challengeSvc.GetAndValidate(ctx, challengeID)
	if err != nil {
		h.errorResponse(c, err)
		return
	}

	// 2. prerequisite not fully met → verify prerequisite
	if ch.IsUnmet() {
		h.handlePrerequisiteVerification(c, ctx, ch, &req)
		return
	}

	// 3. main verification + token issuance
	h.handleMainVerification(c, ctx, ch, &req)
}

// --- 账户关联 ---

// GetIdentifyContext GET /api/binding
// 获取识别到的已有用户信息（前端关联确认页展示用）
func (h *Handler) GetIdentifyContext(c *gin.Context) {
	flowID := getAuthSessionCookie(c)
	if flowID == "" {
		h.errorResponse(c, autherrors.NewFlowNotFound("missing session"))
		return
	}

	ctx := c.Request.Context()

	flow := h.authenticateSvc.GetAndValidateFlow(ctx, flowID)
	if flow.Failed() {
		h.flowErrorResponse(c, flow)
		return
	}

	if !flow.IdentifiedUser() {
		h.errorResponse(c, autherrors.NewInvalidRequest("no identified user"))
		return
	}

	resp := &IdentifyResponse{
		Connection: flow.Connection,
		User: &IdentifiedUser{
			Nickname: flow.User.GetNickname(),
			Picture:  flow.User.GetPicture(),
		},
	}

	c.JSON(http.StatusOK, resp)
}

// ConfirmIdentify POST /api/binding，确认或取消账户关联。
func (h *Handler) ConfirmIdentify(c *gin.Context) {
	var req ConfirmIdentifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	ctx := c.Request.Context()
	flow, err := h.loadFlow(ctx, getAuthSessionCookie(c))
	if err != nil {
		h.respondFlowError(c, flow, err)
		return
	}
	defer h.saveFlow(ctx, flow)
	if !flow.IdentifiedUser() {
		h.errorResponse(c, autherrors.NewInvalidRequest("no identified user"))
		return
	}
	if !req.Confirm {
		flow.User = nil
		h.respondFlow(c, flow, false)
		return
	}
	if err := h.linkIdentifiedUser(ctx, flow); err != nil {
		h.errorResponse(c, err)
		return
	}
	if err := h.authorizeAndGenerateCode(ctx, flow); err != nil {
		h.errorResponse(c, err)
		return
	}
	if flow.State == types.FlowStateCompleted {
		openID := flow.User.OpenID
		h.pool.GoWithContext(ctx, func(ctx context.Context) {
			if err := h.userSvc.UpdateLastLogin(ctx, openID); err != nil {
				logger.Warnf("[Handler] 异步更新登录时间失败: %v", err)
			}
		})
	}
	h.respondFlow(c, flow, false)
}

// --- Token ---

// Token POST /api/token
//
// 按 Content-Type 路由：
//   - application/x-www-form-urlencoded：authorization_code（单/多 audience 由 flow 决定，响应分别为扁平或 keyed）+ refresh_token。
//     提交 code 换取 token 时统一使用 form，客户端按响应结构解析即可。
//   - application/json：client_credentials 等多 audience 场景。
func (h *Handler) Token(c *gin.Context) {
	if c.ContentType() == "application/json" {
		h.tokenMultiAudience(c)
		return
	}
	h.tokenForm(c)
}

// --- 权限检查 ---

// Check POST /api/check
// 关系检查接口（使用 CT 认证）
// 检查指定主体是否具有指定的关系权限
// 返回：
//   - 200: 检查完成（permitted: true/false）
//   - 401: CT 无效
func (h *Handler) Check(c *gin.Context) {
	ctx := c.Request.Context()

	catClaims, err := h.clientTokenFromRequest(c)
	if err != nil {
		logger.Debugf("[Handler] verify CT failed: %v", err)
		c.JSON(http.StatusUnauthorized, CheckResponse{
			Error:   "unauthorized",
			Message: "invalid CT",
		})
		return
	}

	// 2. 解析请求
	var req CheckRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	serviceID := catClaims.ClientID()

	objectType := req.ObjectType
	if objectType == "" {
		objectType = "*"
	}
	objectID := req.ObjectID
	if objectID == "" {
		objectID = "*"
	}

	results, err := h.authorizeSvc.CheckRelations(ctx, serviceID, req.SubjectID, req.Relations, objectType, objectID)
	if err != nil {
		logger.Warnf("[Handler] check relation failed: %v", err)
		c.JSON(http.StatusInternalServerError, CheckResponse{
			Error:   "internal_error",
			Message: "check relation failed",
		})
		return
	}

	c.JSON(http.StatusOK, CheckResponse{
		Results: results,
	})
}

// --- 登出与撤销 ---

// Revoke POST /api/revoke
// 撤销 Token
func (h *Handler) Revoke(c *gin.Context) {
	var req RevokeRequest
	if err := c.ShouldBind(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	if c.GetHeader("Origin") != "" {
		refreshToken, err := h.authorizeSvc.GetRefreshToken(c.Request.Context(), req.Token)
		if err != nil {
			c.Status(http.StatusOK)
			return
		}
		if req.ClientID != "" && req.ClientID != refreshToken.ClientID {
			h.errorResponse(c, autherrors.NewInvalidRequest("client_id mismatch"))
			return
		}
		if !h.allowClientOrigin(c, refreshToken.ClientID) {
			return
		}
	}

	// RFC 7009: 即使 token 无效，也应返回 200
	if err := h.authorizeSvc.RevokeRefreshToken(c.Request.Context(), req.Token); err != nil {
		logger.Warnf("[Handler] revoke token failed: %v", err)
	}
	c.Status(http.StatusOK)
}

// Logout POST /api/logout
// 登出（撤销 refresh token + 清除 SSO cookie）
func (h *Handler) Logout(c *gin.Context) {
	h.revokeAndClearSSO(c, h.openIDFromRequest(c))
	c.Status(http.StatusOK)
}

// LogoutGET GET /api/logout
// 重定向式登出：清除 SSO cookie 后 302 到 return_to。client_id 必填，return_to 可选（缺省时用 Referer 或 allowed_origins 首个）
func (h *Handler) LogoutGET(c *gin.Context) {
	clientID := c.Query(QueryClientID)
	if clientID == "" {
		c.Redirect(http.StatusFound, "/")
		return
	}

	app, err := h.provisionSvc.GetApplication(c.Request.Context(), clientID)
	if err != nil {
		logger.Warnf("[Handler] LogoutGET app not found: %v", err)
		c.Redirect(http.StatusFound, "/")
		return
	}

	returnTo := c.Query("return_to")
	referer := c.GetHeader("Referer")
	redirectURL, err := app.ResolveLogoutRedirect(returnTo, referer)
	if err != nil {
		if errors.Is(err, models.ErrLogoutURINotConfigured) {
			h.errorResponse(c, autherrors.NewInvalidRequest("allowed_logout_uris not configured"))
		} else {
			h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		}
		return
	}

	h.revokeAndClearSSO(c, h.openIDFromRequestOrSSOCookie(c, app))

	c.Redirect(http.StatusFound, redirectURL)
}

// --- 公钥 ---

// PublicKeys GET /api/pubkeys
// 获取 PASETO 公钥
func (h *Handler) PublicKeys(c *gin.Context) {
	clientID := c.Query(QueryClientID)
	if clientID == "" {
		h.errorResponse(c, autherrors.NewInvalidRequest("client_id is required"))
		return
	}

	publicKey, err := h.authorizeSvc.GetPublicKey(c.Request.Context(), clientID)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			h.errorResponse(c, autherrors.NewClientNotFound("client not found"))
			return
		}
		h.errorResponse(c, err)
		return
	}

	maxAge := int(config.GetPublicKeyCacheMaxAge().Seconds())
	c.Header("Cache-Control", fmt.Sprintf("public, max-age=%d", maxAge))
	c.JSON(http.StatusOK, publicKey)
}

func (h *Handler) consumeOAuthCallbackTransaction(ctx context.Context, connection, flowID, state string) (*idp.OAuthTransaction, error) {
	if !idp.IsOAuthRedirectConnection(connection) {
		return nil, autherrors.NewInvalidRequest("unsupported oauth connection")
	}
	if flowID == "" {
		return nil, autherrors.NewFlowNotFound("missing session")
	}
	transaction, err := h.authenticateSvc.ConsumeOAuthTransaction(ctx, state)
	if err != nil {
		return nil, autherrors.NewInvalidRequest("invalid or expired oauth state")
	}
	if transaction.FlowID != flowID || transaction.Connection != connection {
		return nil, autherrors.NewInvalidRequest("oauth transaction mismatch")
	}
	return transaction, nil
}

func (h *Handler) clientTokenFromRequest(c *gin.Context) (*pkgtoken.ClientToken, error) {
	tokenStr := bearerToken(c.GetHeader(HeaderAuthorization))
	if tokenStr == "" {
		return nil, errors.New("missing client token")
	}

	t, err := h.tokenSvc.Verify(c.Request.Context(), tokenStr)
	if err != nil {
		return nil, err
	}
	claims, ok := t.(*pkgtoken.ClientToken)
	if !ok {
		return nil, errors.New("expected CT token")
	}
	return claims, nil
}

func bearerToken(auth string) string {
	if strings.HasPrefix(auth, BearerPrefix) {
		return auth[len(BearerPrefix):]
	}
	return auth
}

func (h *Handler) openIDFromRequest(c *gin.Context) string {
	return aegisguard.OpenID(c.Request.Context())
}

func (h *Handler) openIDFromRequestOrSSOCookie(c *gin.Context, app *models.Application) string {
	if openID := h.openIDFromRequest(c); openID != "" {
		return openID
	}
	raw := getSSOCookie(c)
	if raw == "" {
		return ""
	}
	sso, err := h.verifySSOToken(c.Request.Context(), raw)
	if err != nil {
		return ""
	}
	return sso.GetOpenID(app.DomainID)
}

func (h *Handler) revokeAndClearSSO(c *gin.Context, openID string) {
	if openID != "" {
		if err := h.authorizeSvc.RevokeUserRefreshTokens(c.Request.Context(), openID); err != nil {
			logger.Warnf("[Handler] logout revoke tokens failed: %v", err)
		}
	}
	clearSSOCookie(c)
}

// ==================== 私有方法（按引用顺序） ====================

// --- Authorize 引用链 ---

func validateAuthorizeRequest(req *types.AuthRequest) *autherrors.AuthError {
	if !validRedirectURISyntax(req.RedirectURI) {
		return autherrors.NewInvalidRequest("invalid redirect_uri")
	}
	if req.ResponseType != "code" {
		return autherrors.New(http.StatusBadRequest, "unsupported_response_type", "only response_type code is supported")
	}
	if !validS256Challenge(req.CodeChallenge) || req.CodeChallengeMethod != "S256" {
		return autherrors.NewInvalidRequest("a valid S256 code_challenge is required")
	}
	if authErr := validateAuthorizationPrompt(req.Prompt); authErr != nil {
		return authErr
	}
	if req.Audience == "" && len(req.Audiences) == 0 {
		return autherrors.NewInvalidRequest("audience or audiences is required")
	}
	if req.Audience != "" && len(req.Audiences) > 0 {
		return autherrors.NewInvalidRequest("audience and audiences are mutually exclusive")
	}
	for audience, settings := range req.Audiences {
		if audience == "" || settings == nil {
			return autherrors.NewInvalidRequest("audiences must contain resource identifiers and scope objects")
		}
	}
	return nil
}

func collectAudiences(req *types.AuthRequest) ([]string, *autherrors.AuthError) {
	if req.Audience != "" {
		return []string{req.Audience}, nil
	}
	if len(req.Audiences) > 10 {
		return nil, autherrors.NewInvalidRequest("too many audiences: max 10")
	}
	audiences := make([]string, 0, len(req.Audiences))
	for aud := range req.Audiences {
		audiences = append(audiences, aud)
	}
	slices.Sort(audiences)
	return audiences, nil
}

func (h *Handler) validateAudiences(ctx context.Context, clientID string, audiences []string) ([]models.Service, error) {
	relations, err := h.provisionSvc.GetAppServiceRelations(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("check relation: %w", err)
	}
	allowedSet := make(map[string]bool, len(relations))
	for _, rel := range relations {
		allowedSet[rel.ServiceID] = true
	}

	services := make([]models.Service, 0, len(audiences))
	for _, aud := range audiences {
		s, err := h.provisionSvc.GetService(ctx, aud)
		if err != nil {
			if errs.IsKind(err, errs.KindNotFound) {
				return nil, autherrors.NewServiceNotFoundf("service not found: %s", aud)
			}
			return nil, err
		}
		if !allowedSet[aud] {
			return nil, autherrors.NewAccessDeniedf("application %s has no access to service %s", clientID, aud)
		}
		services = append(services, *s)
	}
	return services, nil
}

func buildAuthContext(flow *types.AuthFlow) any {
	base := AuthContextBase{}
	if flow.Application != nil {
		base.Application = &ApplicationInfo{
			DomainID:    flow.Application.DomainID,
			AppID:       flow.Application.AppID,
			Name:        flow.Application.Name,
			Description: flow.Application.Description,
			LogoURL:     flow.Application.LogoURL,
		}
	}

	if flow.Request != nil && len(flow.Request.Audiences) > 0 {
		services := flow.Services
		if len(services) == 0 && flow.Service != nil {
			services = []models.Service{*flow.Service}
		}
		infos := make([]ServiceInfo, 0, len(services))
		for i := range services {
			infos = append(infos, buildServiceInfo(&services[i], flow.Application))
		}
		return MultiAudienceContext{AuthContextBase: base, Services: infos}
	}

	var service *ServiceInfo
	if flow.Service != nil {
		info := buildServiceInfo(flow.Service, flow.Application)
		service = &info
	}
	return SingleAudienceContext{AuthContextBase: base, Service: service}
}

func buildServiceInfo(service *models.Service, application *models.Application) ServiceInfo {
	domainID := service.DomainID
	if domainID == models.InheritedDomainID && application != nil {
		domainID = application.DomainID
	}
	return ServiceInfo{
		DomainID:    domainID,
		ServiceID:   service.ServiceID,
		Name:        service.Name,
		Description: service.Description,
		LogoURL:     service.LogoURL,
	}
}

// --- Login 引用链 ---

// resolveUser 解析用户信息并回写到 flow
// 识别到已有用户时保留 Initialized 状态，由外层进入账户关联交互。
func (h *Handler) resolveUser(ctx context.Context, flow *types.AuthFlow) error {
	connection := flow.Connection
	domain := flow.Application.DomainID

	identity := flow.GetIdentity(connection)
	if identity == nil {
		return errs.Internal(errors.New("identity not found in flow"))
	}

	// 1. 查询用户的全部身份
	allIdentities, err := h.userSvc.ListIdentitiesByIdentity(ctx, identity)
	if err != nil {
		return err
	}

	if len(allIdentities) == 0 {
		// IDP 身份不存在，尝试通过邮箱/手机号查找已有用户（Account Linking）
		existingUser := h.findExistingUser(ctx, idp.Domain(domain), flow.Identify)

		if existingUser != nil {
			// 找到已有用户，直接设到 flow.User（State 保持 Initialized），由 actions 机制驱动前端
			flow.User = existingUser
			logger.Infof("[Handler] Account Linking: 识别到已有用户 - Domain: %s, OpenID: %s, Connection: %s",
				domain, existingUser.OpenID, connection)
			return nil
		}

		// 未找到已有用户，检查该 IDP 是否在域的 IDP 配置中（有配置即允许）
		domainIDPConfigs, err := h.provisionSvc.ListDomainIDPConfigs(ctx, domain)
		if err != nil {
			return fmt.Errorf("get domain idp configs: %w", err)
		}
		if !slices.ContainsFunc(domainIDPConfigs, func(cfg *models.DomainIDPConfig) bool {
			return cfg.IDPType == connection
		}) {
			return autherrors.NewAccessDenied("registration not allowed for this IDP")
		}

		// 创建新用户及当前认证身份
		allIdentities, err = h.userSvc.CreateUser(ctx, identity, flow.Identify)
		if err != nil {
			return err
		}
	}

	// 2. 找到当前域下的 global 身份，获取用户信息
	globalIdentity := allIdentities.FindByDomainAndIDP(domain, idp.TypeGlobal)
	if globalIdentity == nil {
		return errs.Internal(errors.New("global identity not found for domain"))
	}

	u, err := h.userSvc.GetUser(ctx, globalIdentity.UID)
	if err != nil {
		return fmt.Errorf("get user after identity resolved: %w", err)
	}

	// 回写到 flow
	flow.Identities = allIdentities
	flow.SetAuthenticated(u)

	// 异步更新最后登录时间
	openid := u.OpenID
	h.pool.GoWithContext(ctx, func(ctx context.Context) {
		if err := h.userSvc.UpdateLastLogin(ctx, openid); err != nil {
			logger.Warnf("[Handler] 异步更新登录时间失败: %v", err)
		}
	})

	return nil
}

// findExistingUser 根据域类型查找已有用户
// platform 域通过邮箱查找，consumer 域通过手机号查找
func (h *Handler) findExistingUser(ctx context.Context, domain idp.Domain, userInfo *models.TUserInfo) *models.UserWithDecrypted {
	if userInfo == nil {
		return nil
	}

	switch domain {
	case idp.DomainPlatform:
		if userInfo.Email == "" {
			return nil
		}
		user, err := h.userSvc.FindUserByEmail(ctx, userInfo.Email)
		if err != nil {
			return nil
		}
		return user

	case idp.DomainConsumer:
		if userInfo.Phone == "" {
			return nil
		}
		user, err := h.userSvc.FindUserByPhone(ctx, userInfo.Phone)
		if err != nil {
			return nil
		}
		return user
	}

	return nil
}

// issueSSOCookie 签发 SSO Token 并设置 cookie
// 合并已有 SSO 身份：如果用户已有其他域的 SSO 会话，保留并追加当前域身份
func (h *Handler) issueSSOCookie(c *gin.Context, ctx context.Context, flow *types.AuthFlow) {
	if flow.User == nil || flow.Application == nil {
		return
	}

	domainID := flow.Application.DomainID

	// 合并已有 SSO 身份，优先复用当前 flow 已验签的 SSO
	identities := make(map[string]string)
	if len(flow.SSO) > 0 {
		maps.Copy(identities, flow.SSO)
	} else if raw := getSSOCookie(c); raw != "" {
		if oldSSO, err := h.verifySSOToken(ctx, raw); err == nil {
			identities = oldSSO.GetIdentities()
		}
	}

	// 追加/覆盖当前域的身份
	identities[domainID] = flow.User.OpenID

	sso := pkgtoken.NewClaimsBuilder().
		Issuer(token.SSOIssuer).
		ClientID(token.SSOClientID).
		Audience(token.SSOAudience).
		ExpiresIn(config.GetSSOTTL()).
		Build(token.NewSSOTokenBuilder().
			Identities(identities))

	tokenString, err := h.tokenSvc.Issue(ctx, sso)
	if err != nil {
		logger.Warnf("[Handler] SSO token 签发失败: %v", err)
		return
	}
	logger.Debugf("[Handler] SSO token 签发成功, domain=%s, identities=%v", domainID, identities)
	setSSOCookie(c, tokenString)
}

// --- Challenge 引用链 ---

// handleExchange 处理 Exchange 类 channel_type（code → principal → ChallengeToken）
func (h *Handler) handleExchange(c *gin.Context, ctx context.Context, req *challenge.InitiateRequest) {
	if req.Type == "" {
		h.errorResponse(c, autherrors.NewInvalidRequest("type is required for exchange challenge"))
		return
	}

	// 将 appID 注入 context，供 IDP provider 动态解析密钥
	exchangeCtx := idp.WithAppID(ctx, req.ClientID)
	principal, err := h.challengeSvc.Exchange(exchangeCtx, req.ChannelType, req.Channel)
	if err != nil {
		h.errorResponse(c, err)
		return
	}

	expiresIn := config.GetChallengeBusinessExpiresIn()

	ct := pkgtoken.NewClaimsBuilder().
		Issuer(h.tokenSvc.GetIssuer()).
		ClientID(req.ClientID).
		Audience(req.Audience).
		ExpiresIn(expiresIn).
		Build(pkgtoken.NewChallengeTokenBuilder().
			Subject(principal).
			Type(req.Type))

	tokenStr, err := h.tokenSvc.Issue(ctx, ct)
	if err != nil {
		logger.Errorf("[Exchange Challenge] 签发 ChallengeToken 失败: %v", err)
		h.errorResponse(c, fmt.Errorf("issue challenge token: %w", err))
		return
	}

	c.JSON(http.StatusOK, &challenge.InitiateResponse{
		ChallengeToken: tokenStr,
		ExpiresIn:      int(expiresIn.Seconds()),
	})
}

func (h *Handler) handlePrerequisiteVerification(c *gin.Context, ctx context.Context, ch *types.Challenge, req *challenge.VerifyRequest) {
	if !ch.Required.Contains(req.Type) {
		c.JSON(http.StatusPreconditionFailed, &challenge.VerifyResponse{
			Required: ch.Required,
		})
		return
	}

	verified, err := h.challengeSvc.Verify(ctx, ch, req)
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	if !verified {
		h.errorResponse(c, autherrors.NewInvalidRequest("prerequisite verification failed"))
		return
	}

	if ch.IsUnmet() {
		if err := h.challengeSvc.Save(ctx, ch); err != nil {
			h.errorResponse(c, err)
			return
		}
		c.JSON(http.StatusOK, &challenge.VerifyResponse{
			Required: ch.Required,
		})
		return
	}

	if err := h.initiateChallenge(ctx, ch); err != nil {
		h.errorResponse(c, err)
		return
	}
	c.JSON(http.StatusOK, &challenge.VerifyResponse{
		RetryAfter: ch.RetryAfter,
		Options:    challengeOptions(ch),
	})
}

func (h *Handler) handleMainVerification(c *gin.Context, ctx context.Context, ch *types.Challenge, req *challenge.VerifyRequest) {
	decision, err := h.challengeSvc.Probe(ctx, ch)
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	if decision.Has(aegisac.RateLimited) {
		h.errorResponse(c, autherrors.NewTooManyRequests(decision.RetryAfter))
		return
	}

	verified, err := h.challengeSvc.Verify(ctx, ch, req)
	if err != nil {
		h.eventPublisher().PublishChallengeFailed(ctx, ch, c.ClientIP(), "verify_error")
		h.errorResponse(c, err)
		return
	}

	if !verified {
		h.eventPublisher().PublishChallengeFailed(ctx, ch, c.ClientIP(), "invalid_proof")
		failDecision, strikeErr := h.challengeSvc.RecordFailure(ctx, ch)
		if strikeErr != nil {
			h.errorResponse(c, strikeErr)
			return
		}
		if failDecision.Has(aegisac.RateLimited) {
			h.errorResponse(c, autherrors.NewTooManyRequests(failDecision.RetryAfter))
			return
		}
		h.errorResponse(c, autherrors.NewInvalidRequest("verification failed"))
		return
	}

	h.challengeSvc.ResetFailure(ctx, ch)

	if ch.Channel == "" {
		h.errorResponse(c, errs.Internal(errors.New("challenge subject is empty")))
		return
	}

	if err = h.challengeSvc.Delete(ctx, ch.ID); err != nil {
		logger.Warnf("[验证 Challenge] 删除 Challenge 失败: %v", err)
	}

	ct := pkgtoken.NewClaimsBuilder().
		Issuer(h.tokenSvc.GetIssuer()).
		ClientID(ch.ClientID).
		Audience(ch.Audience).
		ExpiresIn(ch.ExpiresIn()).
		Build(pkgtoken.NewChallengeTokenBuilder().
			Subject(ch.Channel).
			Type(ch.Type))

	tokenStr, err := h.tokenSvc.Issue(ctx, ct)
	if err != nil {
		logger.Errorf("[验证 Challenge] 签发 ChallengeToken 失败: %v", err)
		h.errorResponse(c, fmt.Errorf("issue challenge token: %w", err))
		return
	}
	h.eventPublisher().PublishChallengeVerified(ctx, ch, c.ClientIP())
	c.JSON(http.StatusOK, &challenge.VerifyResponse{
		Verified:       true,
		ChallengeToken: tokenStr,
		ExpiresIn:      int(ch.ExpiresIn().Seconds()),
	})
}

func (h *Handler) saveFlow(ctx context.Context, flow *types.AuthFlow) {
	if flow.State == types.FlowStateCompleted {
		return
	}
	if err := h.authenticateSvc.SaveFlow(ctx, flow); err != nil {
		logger.Warnf("[Handler] 保存 flow 失败: %v", err)
	}
}

func (h *Handler) idpInitiator(connection string) (idpInitiator, error) {
	auth, ok := authenticator.GlobalRegistry().Get(connection)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("connection %s is not configured", connection)
	}
	initiator, ok := auth.(idpInitiator)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("connection %s does not support idp initiate", connection)
	}
	return initiator, nil
}

func ensureIDPEnabled(flow *types.AuthFlow, connection string) error {
	cfg := flow.ConnectionMap[connection]
	if cfg == nil || cfg.Type != types.ConnTypeIDP {
		return autherrors.NewInvalidRequestf("connection %s is not enabled for this application", connection)
	}
	return nil
}

func (h *Handler) initiateChallenge(ctx context.Context, ch *types.Challenge) error {
	if err := h.challengeSvc.Initiate(ctx, ch); err != nil {
		return err
	}
	defer func() {
		ch.DeliveryData = nil
	}()
	if err := h.challengeSvc.Save(ctx, ch); err != nil {
		return err
	}
	if err := h.eventPublisher().PublishChallengeInitiated(ctx, ch, ch.IP); err != nil {
		logger.Errorf("[Challenge] 发布发起事件失败: id=%s channel_type=%s err=%v", ch.ID, ch.ChannelType, err)
		return fmt.Errorf("dispatch verification challenge: %w", err)
	}
	return nil
}

func (h *Handler) eventPublisher() events.Publisher {
	if h.events == nil {
		return events.NewNoopPublisher()
	}
	return h.events
}

func challengeOptions(ch *types.Challenge) any {
	options, _ := ch.GetData(types.ChallengeDataOptions)
	return options
}

// --- Token 引用链 ---

// tokenForm form 请求：authorization_code 单/多由 flow 决定，refresh_token 走单 audience
func (h *Handler) tokenForm(c *gin.Context) {
	var req authorize.TokenRequest
	if err := c.ShouldBindWith(&req, binding.FormPost); err != nil {
		h.tokenErrorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	authentication, err := resolveTokenClientCredentials(c, &req.ClientID)
	if err != nil {
		h.tokenErrorResponse(c, err)
		return
	}
	app, err := h.authorizeSvc.AuthenticateClient(c.Request.Context(), req.ClientID, authentication)
	if err != nil {
		h.tokenErrorResponse(c, err)
		return
	}
	req.ClientID = app.AppID
	if c.GetHeader("Origin") != "" && !middleware.AllowOrigin(c, app.GetAllowedOrigins()) {
		return
	}
	logger.Infof("[Token] 进入 token 交换 - grant_type: %s, client_id: %s", req.GrantType, req.ClientID)

	if req.GrantType == authorize.GrantTypeClientCredentials {
		h.handleClientCredentialsForm(c, &app.Application, authentication, req.Audience, req.Scope)
		return
	}

	if req.GrantType == authorize.GrantTypeAuthorizationCode {
		resp, err := h.authorizeSvc.ExchangeAuthCodeForm(c.Request.Context(), &req)
		if err != nil {
			logger.Warnf("[Token] token 交换失败 - grant_type: %s, client_id: %s, error: %v", req.GrantType, req.ClientID, err)
			h.tokenErrorResponse(c, err)
			return
		}
		logger.Infof("[Token] token 交换成功 - grant_type: %s, client_id: %s", req.GrantType, req.ClientID)
		c.JSON(http.StatusOK, resp)
		return
	}

	resp, err := h.authorizeSvc.ExchangeToken(c.Request.Context(), &req)
	if err != nil {
		logger.Warnf("[Token] token 交换失败 - grant_type: %s, client_id: %s, error: %v", req.GrantType, req.ClientID, err)
		h.tokenErrorResponse(c, err)
		return
	}
	logger.Infof("[Token] token 交换成功 - grant_type: %s, client_id: %s", req.GrantType, req.ClientID)
	c.JSON(http.StatusOK, resp)
}

// tokenMultiAudience JSON token 交换（支持 authorization_code 与 client_credentials）
func (h *Handler) tokenMultiAudience(c *gin.Context) {
	var req authorize.MultiAudienceTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.tokenErrorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	authentication, err := resolveTokenClientCredentials(c, &req.ClientID)
	if err != nil {
		h.tokenErrorResponse(c, err)
		return
	}
	app, err := h.authorizeSvc.AuthenticateClient(c.Request.Context(), req.ClientID, authentication)
	if err != nil {
		h.tokenErrorResponse(c, err)
		return
	}
	req.ClientID = app.AppID
	if c.GetHeader("Origin") != "" && !middleware.AllowOrigin(c, app.GetAllowedOrigins()) {
		return
	}

	logger.Infof("[Token] 进入 JSON token 交换 - grant_type: %s, client_id: %s", req.GrantType, req.ClientID)

	if req.GrantType == authorize.GrantTypeClientCredentials {
		h.handleClientCredentialsJSON(c, &app.Application, authentication, &req)
		return
	}

	resp, err := h.authorizeSvc.ExchangeMultiAudienceToken(c.Request.Context(), &req)
	if err != nil {
		logger.Warnf("[Token] 多 audience token 交换失败 - grant_type: %s, client_id: %s, error: %v", req.GrantType, req.ClientID, err)
		h.tokenErrorResponse(c, err)
		return
	}

	logger.Infof("[Token] 多 audience token 交换成功 - grant_type: %s, client_id: %s", req.GrantType, req.ClientID)
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) handleClientCredentialsForm(
	c *gin.Context,
	app *models.Application,
	authentication authorize.ClientAuthentication,
	audience, scope string,
) {
	if authentication.Method == authorize.ClientAuthMethodNone {
		h.tokenErrorResponse(c, autherrors.NewInvalidClient("confidential client authentication is required for client_credentials"))
		return
	}
	resp, err := h.authorizeSvc.ExchangeClientCredentials(c.Request.Context(), app, audience, scope)
	if err != nil {
		logger.Warnf("[Token] client_credentials 交换失败 - client_id: %s, audience: %s, error: %v", app.AppID, audience, err)
		h.tokenErrorResponse(c, err)
		return
	}
	logger.Infof("[Token] client_credentials 交换成功 - client_id: %s, audience: %s", app.AppID, audience)
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) handleClientCredentialsJSON(
	c *gin.Context,
	app *models.Application,
	authentication authorize.ClientAuthentication,
	req *authorize.MultiAudienceTokenRequest,
) {
	if authentication.Method == authorize.ClientAuthMethodNone {
		h.tokenErrorResponse(c, autherrors.NewInvalidClient("confidential client authentication is required for client_credentials"))
		return
	}
	hasSingle := strings.TrimSpace(req.Audience) != ""
	hasMulti := len(req.Audiences) > 0
	if hasSingle == hasMulti {
		h.tokenErrorResponse(c, autherrors.NewInvalidRequest("exactly one of audience or audiences is required for client_credentials"))
		return
	}
	if hasSingle {
		resp, err := h.authorizeSvc.ExchangeClientCredentials(c.Request.Context(), app, req.Audience, req.Scope)
		if err != nil {
			logger.Warnf("[Token] client_credentials 交换失败 - client_id: %s, audience: %s, error: %v", app.AppID, req.Audience, err)
			h.tokenErrorResponse(c, err)
			return
		}
		logger.Infof("[Token] client_credentials 交换成功 - client_id: %s, audience: %s", app.AppID, req.Audience)
		c.JSON(http.StatusOK, resp)
		return
	}
	resp, err := h.authorizeSvc.ExchangeMultiAudienceClientCredentials(c.Request.Context(), app, req.Audiences)
	if err != nil {
		logger.Warnf("[Token] 多 audience client_credentials 交换失败 - client_id: %s, error: %v", app.AppID, err)
		h.tokenErrorResponse(c, err)
		return
	}
	logger.Infof("[Token] 多 audience client_credentials 交换成功 - client_id: %s", app.AppID)
	c.JSON(http.StatusOK, resp)
}

// --- 共享私有方法 ---

// allowClientOrigin applies browser policy only after the caller has confirmed token ownership.
func (h *Handler) allowClientOrigin(c *gin.Context, clientID string) bool {
	if c.GetHeader("Origin") == "" {
		return true
	}
	if clientID == "" {
		return middleware.AllowOrigin(c, nil)
	}
	app, err := h.provisionSvc.GetApplication(c.Request.Context(), clientID)
	if err != nil {
		return middleware.AllowOrigin(c, nil)
	}
	return middleware.AllowOrigin(c, app.GetAllowedOrigins())
}

// authorizeAndGenerateCode 准备授权并生成授权码
// 调用前需确保 flow 已通过 resolveUser 设置好 User 和 Identities
func (h *Handler) authorizeAndGenerateCode(ctx context.Context, flow *types.AuthFlow) error {
	// 1. 检查服务的身份要求
	if err := h.authorizeSvc.CheckIdentityRequirements(ctx, flow); err != nil {
		logger.Errorf("[Handler] 身份要求检查失败: %v", err)
		return err
	}

	// 2. 计算 scope 交集
	grantedScopes, err := h.authorizeSvc.ComputeGrantedScopes(flow)
	if err != nil {
		logger.Errorf("[Handler] 计算 scope 失败: %v", err)
		return err
	}
	flow.SetAuthorized(grantedScopes)

	// 3. 生成授权码并回写到 flow.AuthCode
	if err := h.authorizeSvc.GenerateAuthCode(ctx, flow); err != nil {
		logger.Errorf("[Handler] 生成授权码失败: %v", err)
		return fmt.Errorf("generate auth code: %w", err)
	}

	return nil
}

// --- 错误响应 ---

// tokenErrorResponse Token 接口专用错误响应
// 保留原始错误类型（如 invalid_request→400），返回 OAuth 2.0 规范的 error/error_description
func (h *Handler) tokenErrorResponse(c *gin.Context, err error) {
	authErr := autherrors.Resolve(c, err)
	if authErr.Code == autherrors.CodeInvalidClient {
		c.Header("WWW-Authenticate", `Basic realm="token"`)
	}
	c.JSON(authErr.HTTPStatus, gin.H{
		"error":             authErr.Code,
		"error_description": authErr.Description,
	})
}

func resolveTokenClientCredentials(
	c *gin.Context,
	clientID *string,
) (authorize.ClientAuthentication, error) {
	if _, hasBodySecret := c.GetPostForm("client_secret"); hasBodySecret {
		return authorize.ClientAuthentication{}, autherrors.NewInvalidClient("client_secret_post is not supported")
	}
	headerAuthentication, hasHeaderAuthentication, err := resolveTokenAuthorizationHeader(c, clientID)
	if err != nil {
		return authorize.ClientAuthentication{}, err
	}
	if hasHeaderAuthentication {
		return headerAuthentication, nil
	}
	if *clientID == "" {
		return authorize.ClientAuthentication{}, autherrors.NewInvalidClient("client_id is required")
	}
	return authorize.ClientAuthentication{Method: authorize.ClientAuthMethodNone}, nil
}

func resolveTokenAuthorizationHeader(
	c *gin.Context,
	clientID *string,
) (authorize.ClientAuthentication, bool, error) {
	authorization := c.GetHeader("Authorization")
	if authorization == "" {
		return authorize.ClientAuthentication{}, false, nil
	}

	if basicID, basicSecret, ok := c.Request.BasicAuth(); ok {
		decodedID, err := url.QueryUnescape(basicID)
		if err != nil || decodedID == "" {
			return authorize.ClientAuthentication{}, false, autherrors.NewInvalidClient("client authentication failed")
		}
		decodedSecret, err := url.QueryUnescape(basicSecret)
		if err != nil {
			return authorize.ClientAuthentication{}, false, autherrors.NewInvalidClient("client authentication failed")
		}
		if *clientID != "" && *clientID != decodedID {
			return authorize.ClientAuthentication{}, false, autherrors.NewInvalidClient("client_id mismatch")
		}
		*clientID = decodedID
		return authorize.ClientAuthentication{
			Method:     authorize.ClientAuthMethodSecretBasic,
			Credential: decodedSecret,
		}, true, nil
	}

	if bearerCAT, ok := tokenEndpointBearerCAT(authorization); ok {
		return authorize.ClientAuthentication{
			Method:     authorize.ClientAuthMethodCAT,
			Credential: bearerCAT,
		}, true, nil
	}
	return authorize.ClientAuthentication{}, false, autherrors.NewInvalidClient("unsupported client authentication method")
}

func tokenEndpointBearerCAT(authorization string) (string, bool) {
	scheme, credential, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, pkgtoken.TokenTypeBearer) || credential == "" {
		return "", false
	}
	return credential, true
}

// errorResponse 统一错误响应
// 仅返回 HTTP status code；有附加数据时（429 retry_after、428 required）发送 data
func (h *Handler) errorResponse(c *gin.Context, err error) {
	authErr := autherrors.Resolve(c, err)
	if len(authErr.Data) > 0 {
		c.JSON(authErr.HTTPStatus, authErr.Data)
	} else {
		c.Status(authErr.HTTPStatus)
	}
}

// flowErrorResponse 将已持久化的终态错误交给统一结果出口。
func (h *Handler) flowErrorResponse(c *gin.Context, flow *types.AuthFlow) {
	h.respondFlowError(c, flow, flowAuthError(flow))
}

// ==================== 包级别私有函数 ====================

// --- Auth Session Cookie ---

// setAuthSessionCookie 设置 Auth 会话 Cookie
// 使用 http.SetCookie 以支持 SameSite 属性
// SameSite=None 允许跨站请求携带 Cookie（OAuth 场景需要），必须配合 Secure=true
func setAuthSessionCookie(c *gin.Context, value string) {
	cookie := &http.Cookie{ // #nosec G124 -- secure cookie flags default to true and are controlled by deployment config.
		Name:     AuthSessionCookie,
		Value:    value,
		MaxAge:   config.GetCookieMaxAge(),
		Path:     config.GetCookiePath(),
		Domain:   config.GetCookieDomain(),
		Secure:   config.GetCookieSecure(),
		HttpOnly: config.GetCookieHTTPOnly(),
		SameSite: http.SameSiteNoneMode,
	}
	http.SetCookie(c.Writer, cookie)
}

// clearAuthSessionCookie 清除 Auth 会话 Cookie
func clearAuthSessionCookie(c *gin.Context) {
	cookie := &http.Cookie{ // #nosec G124 -- secure cookie flags default to true and must match the configured cookie for deletion.
		Name:     AuthSessionCookie,
		Value:    "",
		MaxAge:   -1,
		Path:     config.GetCookiePath(),
		Domain:   config.GetCookieDomain(),
		Secure:   config.GetCookieSecure(),
		HttpOnly: config.GetCookieHTTPOnly(),
		SameSite: http.SameSiteNoneMode,
	}
	http.SetCookie(c.Writer, cookie)
}

// getAuthSessionCookie 获取 Auth 会话 Cookie
func getAuthSessionCookie(c *gin.Context) string {
	value, err := c.Cookie(AuthSessionCookie)
	if err != nil {
		return ""
	}
	return value
}

// --- SSO Cookie ---

func setSSOCookie(c *gin.Context, value string) {
	cookie := &http.Cookie{ // #nosec G124 -- secure cookie flags default to true and are controlled by deployment config.
		Name:     config.GetSSOCookieName(),
		Value:    value,
		MaxAge:   config.GetSSOCookieMaxAge(),
		Path:     config.GetCookiePath(),
		Domain:   config.GetCookieDomain(),
		Secure:   config.GetCookieSecure(),
		HttpOnly: config.GetCookieHTTPOnly(),
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(c.Writer, cookie)
}

func clearSSOCookie(c *gin.Context) {
	cookie := &http.Cookie{ // #nosec G124 -- secure cookie flags default to true and must match the configured cookie for deletion.
		Name:     config.GetSSOCookieName(),
		Value:    "",
		MaxAge:   -1,
		Path:     config.GetCookiePath(),
		Domain:   config.GetCookieDomain(),
		Secure:   config.GetCookieSecure(),
		HttpOnly: config.GetCookieHTTPOnly(),
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(c.Writer, cookie)
}

func getSSOCookie(c *gin.Context) string {
	value, err := c.Cookie(config.GetSSOCookieName())
	if err != nil {
		return ""
	}
	return value
}

// --- 重定向与流程控制 ---

// actionRedirect 发送 HTTP 300 Multiple Choices 指令式重定向
// AJAX 请求不会自动跟随 300，前端通过 Location header 获取下一步指令
func actionRedirect(c *gin.Context, location string) {
	c.Header("Location", location)
	c.Status(http.StatusMultipleChoices)
}

// browserRedirect completes a top-level browser navigation after an upstream
// provider callback. Unlike actionRedirect, this response must be followed by
// the browser itself rather than interpreted by Pallas.
func browserRedirect(c *gin.Context, location string) {
	c.Redirect(http.StatusSeeOther, location)
}

// validateOAuthAuthorizationURL prevents a provider implementation or future
// configuration change from turning the 300 Location response into an open
// redirect. Upstream hosts are deliberately fixed per connection.
func validateOAuthAuthorizationURL(connection, rawURL string, transaction *idp.OAuthTransaction) error {
	if transaction == nil {
		return errors.New("oauth transaction is missing")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid oauth authorization URL")
	}

	if err := validateOAuthProviderEndpoint(connection, u); err != nil {
		return err
	}

	query := u.Query()
	if !oauthAuthorizationQueryMatches(query, transaction) {
		return errors.New("oauth authorization URL does not match transaction")
	}
	return nil
}

func validateOAuthProviderEndpoint(connection string, u *url.URL) error {
	switch connection {
	case idp.TypeGoogle:
		if u.Host != "accounts.google.com" || u.Path != "/o/oauth2/v2/auth" {
			return errors.New("unexpected google authorization endpoint")
		}
	case idp.TypeGithub:
		if u.Host != "github.com" || u.Path != "/login/oauth/authorize" {
			return errors.New("unexpected github authorization endpoint")
		}
	default:
		return errors.New("unsupported oauth connection")
	}
	return nil
}

func oauthAuthorizationQueryMatches(query url.Values, transaction *idp.OAuthTransaction) bool {
	return query.Get("state") == transaction.State &&
		query.Get("redirect_uri") == transaction.RedirectURI &&
		query.Get("code_challenge") == transaction.CodeChallenge &&
		query.Get("code_challenge_method") == "S256" &&
		query.Get("response_type") == "code" &&
		query.Get("client_id") != ""
}

func oauthErrorURL(code string) string {
	u, err := url.Parse(config.GetEndpointLogin())
	if err != nil {
		return "/login?oauth_error=provider_failed"
	}
	query := u.Query()
	query.Set("oauth_error", code)
	u.RawQuery = query.Encode()
	return u.String()
}

// unmetRequirements 返回当前 Connection 的 Require 中未验证通过的 connection 列表
// 空切片表示所有前置条件已满足
func unmetRequirements(flow *types.AuthFlow) []string {
	connCfg := flow.GetCurrentConnConfig()
	if connCfg == nil {
		return nil
	}
	// require 只作用于 strategy 路径
	if !connCfg.ContainsStrategy(flow.GetExtra(types.ExtraKeyStrategy)) {
		return nil
	}
	var actions []string
	for _, reqConn := range connCfg.Require {
		if cfg, ok := flow.ConnectionMap[reqConn]; !ok || !cfg.Verified {
			actions = append(actions, reqConn)
		}
	}
	return actions
}

// buildActionURL 基于配置的前端登录端点构建 action URL
// actions 以逗号分隔写入 ?action= 参数
// 使用配置端点而非 Referer/Origin，防止 open redirect
func buildActionURL(actions []string) string {
	base := config.GetEndpointLogin()
	u, err := url.Parse(base)
	if err != nil {
		u = &url.URL{}
	}
	q := u.Query()
	if len(actions) > 0 {
		q.Set("actions", strings.Join(actions, ","))
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func buildAuthCodeRedirectURL(redirectURI string, authCode *types.AuthorizationCode) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}
	query := u.Query()
	query.Set("code", authCode.Code)
	if authCode.State != "" {
		query.Set("state", authCode.State)
	}
	u.RawQuery = query.Encode()
	return u.String()
}
