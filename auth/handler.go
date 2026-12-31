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
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"

	aegisguard "github.com/heliantheons/aegis-go/guard"
	"github.com/heliantheons/aegis-go/utilities/client"
	pkgtoken "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticate"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authorize"
	"github.com/heliantheons/aegis/internal/authz"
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
	authzEngine     *authz.Engine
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
	resp, err := h.authenticateSvc.Initiate(ctx, flow, req.Params)
	if errors.Is(err, aegisac.ErrCaptchaRequired) {
		h.respondFlow(c, flow, false)
		return
	}
	if err != nil {
		h.errorResponse(c, err)
		return
	}
	c.JSON(http.StatusOK, &IDPInitiateResponse{
		Connection: req.Connection,
		Location:   resp.Location,
		Options:    resp.Options,
	})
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

	// 1. 校验请求通道格式、认证等级与登录态
	chType, authOpenID, err := h.resolveChallengeChannel(c, &req)
	if err != nil {
		h.errorResponse(c, err)
		return
	}

	// 2. 校验 client_id、服务 Challenge 配置与 channel_type 白名单
	setting, err := h.challengeSvc.Validate(ctx, &req)
	if err != nil {
		h.errorResponse(c, err)
		return
	}

	// 3. Exchange 路径（code → principal → 账号校验 → ChallengeToken）
	if chType.IsExchange() {
		h.handleExchange(c, ctx, &req, chType, setting)
		return
	}

	// 4. 创建 Challenge（mfa:verify 带外验证因子由后端解析当前用户已绑定目标，签发主体固定为 openID）
	ch, err := h.createChallenge(ctx, &req, chType, authOpenID, setting, c.ClientIP())
	if err != nil {
		h.errorResponse(c, err)
		return
	}

	// 5. 访问控制预检（锁定返回 429，命中人机验证则挂载 captcha 前置条件）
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

	// 6. 发起 Challenge（限流 + 发送验证码等副作用）并持久化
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

	catClaims, err := h.serviceClientTokenFromRequest(c)
	if err != nil {
		logger.Debugf("[Handler] verify service CT failed: %v", err)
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

	singleRelation := strings.TrimSpace(req.Relation)
	relations := req.Relations
	if len(relations) == 0 {
		if singleRelation == "" {
			h.errorResponse(c, autherrors.NewInvalidRequest("relation or relations is required"))
			return
		}
		relations = []string{singleRelation}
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

	results, err := h.authorizeSvc.CheckRelations(ctx, serviceID, req.SubjectID, relations, objectType, objectID)
	if err != nil {
		logger.Warnf("[Handler] check relation failed: %v", err)
		c.JSON(http.StatusInternalServerError, CheckResponse{
			Error:   "internal_error",
			Message: "check relation failed",
		})
		return
	}

	resp := CheckResponse{
		Results: results,
	}
	if singleRelation != "" && len(req.Relations) == 0 {
		resp.Allowed = results[singleRelation]
	}

	c.JSON(http.StatusOK, resp)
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
		refreshToken, err := h.tokenSvc.GetRefreshToken(c.Request.Context(), req.Token)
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
	if err := h.tokenSvc.RevokeRefreshToken(c.Request.Context(), req.Token); err != nil {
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

	publicKey, err := h.tokenSvc.GetPublicKeys(c.Request.Context(), clientID)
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

func (h *Handler) serviceClientTokenFromRequest(c *gin.Context) (*pkgtoken.ClientToken, error) {
	tokenStr := bearerToken(c.GetHeader(HeaderAuthorization))
	if tokenStr == "" {
		return nil, errors.New("missing client token")
	}
	return h.tokenSvc.VerifyServiceClientToken(c.Request.Context(), tokenStr)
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
		if err := h.tokenSvc.RevokeUserRefreshTokens(c.Request.Context(), openID); err != nil {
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

	tokenString, err := h.tokenSvc.IssueSSOToken(ctx, identities, config.GetSSOTTL())
	if err != nil {
		logger.Warnf("[Handler] SSO token 签发失败: %v", err)
		return
	}
	logger.Debugf("[Handler] SSO token 签发成功, domain=%s, identities=%v", domainID, identities)
	setSSOCookie(c, tokenString)
}

// --- Challenge 引用链 ---

// handleExchange 处理 Exchange 类 channel_type（code → principal → 账号校验 → ChallengeToken）
func (h *Handler) handleExchange(c *gin.Context, ctx context.Context, req *challenge.InitiateRequest, chType types.ChannelType, setting *models.ServiceChallengeSetting) {
	// 将 appID 注入 context，供 IDP provider 动态解析密钥
	exchangeCtx := idp.WithAppID(ctx, req.ClientID)
	principal, err := h.challengeSvc.Exchange(exchangeCtx, req.ChannelType, req.Channel)
	if err != nil {
		h.errorResponse(c, err)
		return
	}

	if err := h.checkChallengeAccount(ctx, req.Type, chType, principal); err != nil {
		if errors.Is(err, errChallengeAccountIneligible) {
			h.errorResponse(c, autherrors.NewInvalidCredentials("verification failed"))
			return
		}
		h.errorResponse(c, err)
		return
	}

	expiresIn := config.GetChallengeBusinessExpiresIn()
	if setting != nil && setting.ExpiresIn > 0 {
		expiresIn = time.Duration(setting.ExpiresIn) * time.Second
	}

	tokenStr, err := h.tokenSvc.IssueChallengeToken(ctx, req.ClientID, req.Audience, principal, req.Type, chType, expiresIn)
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

func (h *Handler) resolveChallengeChannel(c *gin.Context, req *challenge.InitiateRequest) (types.ChannelType, string, error) {
	chType := types.ChannelType(req.ChannelType)
	if !chType.IsValid() {
		return "", "", autherrors.NewInvalidRequestf("unsupported channel_type %q", req.ChannelType)
	}
	req.Type = strings.TrimSpace(req.Type)
	if req.Type == "" {
		return "", "", autherrors.NewInvalidRequest("type is required")
	}

	req.Channel = strings.TrimSpace(req.Channel)
	if req.Type == profile.ChallengeTypeMFAVerify {
		openID, err := h.bindMFAChallenge(c, req, chType)
		return chType, openID, err
	}

	if err := h.bindChallengeChannel(c, req, chType); err != nil {
		return "", "", err
	}
	if requiresAuthenticatedChallenge(req.Type) && chType != types.ChannelTypeTOTP {
		openID, err := h.requireAuthenticatedOpenID(c, req.Audience)
		if err != nil {
			return "", "", err
		}
		return chType, openID, nil
	}
	return chType, "", nil
}

func requiresAuthenticatedChallenge(challengeType string) bool {
	switch challengeType {
	case profile.ChallengeTypeStaffEmail,
		profile.ChallengeTypeUserEmail,
		profile.ChallengeTypeUserPhone:
		return true
	default:
		return false
	}
}

func (h *Handler) bindMFAChallenge(c *gin.Context, req *challenge.InitiateRequest, chType types.ChannelType) (string, error) {
	if types.ChannelAssuranceLevel(chType) == types.AssuranceLevelNone {
		return "", autherrors.NewInvalidRequestf("channel_type %q is not a verification factor for mfa:verify", chType)
	}
	if req.Channel != "" {
		return "", autherrors.NewInvalidRequest("channel is not allowed for mfa:verify")
	}
	openID, err := h.requireAuthenticatedOpenID(c, req.Audience)
	if err != nil {
		return "", err
	}
	if chType.IsMFA() {
		req.Channel = openID
	}
	return openID, nil
}

func (h *Handler) createChallenge(
	ctx context.Context,
	req *challenge.InitiateRequest,
	chType types.ChannelType,
	authOpenID string,
	setting *models.ServiceChallengeSetting,
	ip string,
) (*types.Challenge, error) {
	if req.Type == profile.ChallengeTypeMFAVerify && !chType.IsMFA() {
		if err := h.resolveMFADeliveryChannel(ctx, req, chType, authOpenID); err != nil {
			return nil, err
		}
	}
	ch := req.NewChallenge(setting, ip)
	if req.Type == profile.ChallengeTypeMFAVerify && ch.Channel != authOpenID {
		ch.SetData(types.ChallengeDataSubject, authOpenID)
	}
	return ch, nil
}

func (h *Handler) resolveMFADeliveryChannel(ctx context.Context, req *challenge.InitiateRequest, chType types.ChannelType, openID string) error {
	if h.userSvc == nil {
		return errs.Internal(errors.New("user service is required for mfa challenge"))
	}
	u, err := h.userSvc.GetUser(ctx, openID)
	if err != nil {
		return err
	}
	if u == nil || !u.IsActive() {
		return autherrors.NewAccessDenied("user account is disabled")
	}
	switch chType {
	case types.ChannelTypeEmailOTP:
		if u.Email == nil || !u.EmailVerified {
			return autherrors.NewInvalidRequest("verified email is not bound to account")
		}
		email, ok := user.ParseEmail(*u.Email)
		if !ok {
			return autherrors.NewInvalidRequest("verified email is not bound to account")
		}
		req.Channel = strings.ToLower(email)
		return nil
	case types.ChannelTypeSmsOTP:
		phone := strings.TrimSpace(u.Phone)
		if phone == "" {
			return autherrors.NewInvalidRequest("phone is not bound to account")
		}
		req.Channel = phone
		return nil
	default:
		return autherrors.NewInvalidRequestf("channel_type %q is not supported for mfa:verify", chType)
	}
}

func (h *Handler) bindChallengeChannel(c *gin.Context, req *challenge.InitiateRequest, chType types.ChannelType) error {
	switch {
	case chType.IsExchange():
		if req.Channel == "" {
			return autherrors.NewInvalidRequest("channel is required for exchange challenge")
		}
		return nil

	case chType == types.ChannelTypeTOTP:
		if req.Channel != "" {
			return autherrors.NewInvalidRequest("channel is not allowed for totp")
		}
		openID, err := h.requireAuthenticatedOpenID(c, req.Audience)
		if err != nil {
			return err
		}
		req.Channel = openID
		return nil

	case chType == types.ChannelTypeWebAuthn:
		return h.bindWebAuthnChannel(c, req)

	case chType == types.ChannelTypeEmailOTP || chType == types.ChannelTypeSmsOTP:
		normalized, err := normalizeContactChannel(chType, req.Channel)
		if err != nil {
			return err
		}
		req.Channel = normalized
		return nil

	default:
		if req.Channel == "" {
			return autherrors.NewInvalidRequest("channel is required")
		}
		return nil
	}
}

func (h *Handler) bindWebAuthnChannel(c *gin.Context, req *challenge.InitiateRequest) error {
	openID, err := h.optionalAuthenticatedOpenID(c, req.Audience)
	if err != nil {
		return err
	}
	if openID != "" {
		if req.Channel != "" {
			return autherrors.NewInvalidRequest("channel is not allowed for authenticated webauthn")
		}
		req.Channel = openID
		return nil
	}
	if req.Channel == "" {
		return autherrors.NewInvalidRequest("channel is required for unauthenticated webauthn")
	}
	return nil
}

func normalizeContactChannel(chType types.ChannelType, raw string) (string, error) {
	if raw == "" {
		return "", autherrors.NewInvalidRequest("channel is required")
	}
	if chType == types.ChannelTypeEmailOTP {
		email, ok := user.ParseEmail(raw)
		if !ok {
			return "", autherrors.NewInvalidRequest("invalid email format")
		}
		return email, nil
	}
	if !user.IsValidPhone(raw) {
		return "", autherrors.NewInvalidRequest("invalid phone format")
	}
	return raw, nil
}

func (h *Handler) requireAuthenticatedOpenID(c *gin.Context, audience string) (string, error) {
	openID, err := h.optionalAuthenticatedOpenID(c, audience)
	if err != nil {
		return "", err
	}
	if openID == "" {
		return "", autherrors.NewInvalidToken("authorization header is required")
	}
	return openID, nil
}

func (h *Handler) optionalAuthenticatedOpenID(c *gin.Context, audience string) (string, error) {
	authHeader := strings.TrimSpace(c.GetHeader(client.AuthorizationHeader))
	if authHeader == "" {
		return "", nil
	}
	rawToken := client.TrimBearer(authHeader)
	if rawToken == "" {
		return "", autherrors.NewInvalidToken("invalid authorization header")
	}
	verified, err := h.tokenSvc.Verify(c.Request.Context(), rawToken)
	if err != nil {
		return "", autherrors.NewInvalidToken("invalid access token")
	}
	uat, ok := verified.(*pkgtoken.UserAccessToken)
	if !ok || (audience != "" && uat.Audience() != audience) || uat.OpenID() == "" {
		return "", autherrors.NewInvalidToken("invalid access token")
	}
	return uat.OpenID(), nil
}

func (h *Handler) handlePrerequisiteVerification(c *gin.Context, ctx context.Context, ch *types.Challenge, req *challenge.VerifyRequest) {
	if !ch.Required.Contains(req.Type) {
		c.JSON(http.StatusPreconditionFailed, &challenge.VerifyResponse{
			Required: ch.Required,
		})
		return
	}

	if err := h.challengeSvc.Verify(ctx, ch, req); err != nil {
		if errors.Is(err, authenticator.ErrVerificationFailed) {
			h.errorResponse(c, autherrors.NewInvalidRequest("prerequisite verification failed"))
			return
		}
		h.errorResponse(c, err)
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

	if err := h.challengeSvc.Verify(ctx, ch, req); err != nil {
		if errors.Is(err, authenticator.ErrVerificationFailed) {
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
			h.errorResponse(c, autherrors.NewInvalidCredentials("verification failed"))
			return
		}
		h.eventPublisher().PublishChallengeFailed(ctx, ch, c.ClientIP(), "verify_error")
		h.errorResponse(c, err)
		return
	}

	h.challengeSvc.ResetFailure(ctx, ch)

	subject := ch.GetStringData(types.ChallengeDataSubject)
	if subject == "" {
		subject = ch.Channel
	}
	if subject == "" {
		h.errorResponse(c, errs.Internal(errors.New("challenge subject is empty")))
		return
	}

	if err = h.challengeSvc.Delete(ctx, ch.ID); err != nil {
		logger.Warnf("[验证 Challenge] 删除 Challenge 失败: %v", err)
	}

	tokenStr, err := h.tokenSvc.IssueChallengeToken(ctx, ch.ClientID, ch.Audience, subject, ch.Type, ch.ChannelType, ch.ExpiresIn())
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

func ensureIDPEnabled(flow *types.AuthFlow, connection string) error {
	cfg := flow.ConnectionMap[connection]
	if cfg == nil || cfg.Type != types.ConnTypeIDP {
		return autherrors.NewInvalidRequestf("connection %s is not enabled for this application", connection)
	}
	return nil
}

var errChallengeAccountIneligible = errors.New("challenge account ineligible")

func (h *Handler) initiateChallenge(ctx context.Context, ch *types.Challenge) error {
	if err := h.challengeSvc.ProbeCreateRate(ctx, ch); err != nil {
		return err
	}
	if err := h.checkChallengeAccount(ctx, ch.Type, ch.ChannelType, ch.Channel); err != nil {
		if errors.Is(err, errChallengeAccountIneligible) {
			if err := h.challengeSvc.Save(ctx, ch); err != nil {
				return err
			}
			logger.Infof("[Challenge] 目标账号不满足发送条件，已静默创建占位 Challenge: id=%s type=%s channel_type=%s", ch.ID, ch.Type, ch.ChannelType)
			return nil
		}
		return err
	}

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

// requiredChallengeIDP 返回已约定 Challenge 业务类型要求目标账号必须具备的 IDP 身份；
// 返回空串表示不前置校验账号存在性（如已登录态 staff:email / user:email / user:phone 绑定新联系方式，或已由 UAT 绑定目标的 mfa:verify）。
func requiredChallengeIDP(challengeType string) string {
	switch challengeType {
	case types.ConnStaff + ":verify", profile.ChallengeTypeStaffReset:
		return types.ConnStaff
	case types.ConnUser + ":verify", profile.ChallengeTypeUserReset:
		return types.ConnUser
	default:
		return ""
	}
}

func (h *Handler) checkChallengeAccount(ctx context.Context, challengeType string, chType types.ChannelType, channel string) error {
	if !chType.IsEmail() && !chType.IsMobile() {
		return nil
	}
	requiredIDP := requiredChallengeIDP(challengeType)
	if requiredIDP == "" {
		return nil
	}
	if h.userSvc == nil {
		return errs.Internal(errors.New("user service is required for challenge existence check"))
	}

	var (
		u   *models.UserWithDecrypted
		err error
	)
	if chType.IsEmail() {
		u, err = h.userSvc.FindUserByEmail(ctx, channel)
	} else {
		u, err = h.userSvc.FindUserByPhone(ctx, channel)
	}
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			return errChallengeAccountIneligible
		}
		return err
	}
	if u == nil || !u.IsActive() {
		return errChallengeAccountIneligible
	}
	idpTypes, err := h.userSvc.GetIdentityTypes(ctx, u.OpenID)
	if err != nil {
		return err
	}
	if !slices.Contains(idpTypes, requiredIDP) {
		return errChallengeAccountIneligible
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
