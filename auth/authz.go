package auth

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	pkgtoken "github.com/heliantheons/aegis-go/utilities/token"
	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authz"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/logger"
)

// AuthzCheckResponse 单点可达性检查响应（运行时绝不返回链路）。
type AuthzCheckResponse struct {
	Allowed bool `json:"allowed"`
}

// AuthzExplainRequest 管理端路径诊断请求。
type AuthzExplainRequest struct {
	ServiceID string       `json:"service_id,omitempty"`
	Actor     string       `json:"actor"`
	App       string       `json:"app,omitempty"`
	Scope     string       `json:"scope"`
	Target    string       `json:"target"`
	Edges     []authz.Edge `json:"edges,omitempty"`
}

// SelfCheckRequest 前端 UAT 单点自查请求（严禁传 actor / app / edges）。
type SelfCheckRequest struct {
	Scope  string `json:"scope"`
	Target string `json:"target"`
}

// SelfBatchRequest 前端 UAT 批量自查请求（严禁传 actor / app / edges）。
type SelfBatchRequest struct {
	Items []authz.Item `json:"items"`
}

// SelfScopesRequest 前端 UAT 目标可用 scope 列表请求（严禁传 actor / app / edges）。
type SelfScopesRequest struct {
	Targets []string `json:"targets"`
}

type selfAuthzContext struct {
	serviceID string
	actor     string
	app       string
}

// SetAuthzEngine 注入新一代图与位图权限引擎（nil 表示未启用，调用一律 fail-closed）。
func (h *Handler) SetAuthzEngine(engine *authz.Engine) {
	h.authzEngine = engine
}

// ==================== 后端服务接口（CT 认证） ====================

// AuthzCheck POST /api/authz/check
func (h *Handler) AuthzCheck(c *gin.Context) {
	serviceID, ok := h.requireAuthzService(c)
	if !ok {
		return
	}

	var req authz.CheckReq
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	allowed, err := h.authzEngine.Check(c.Request.Context(), serviceID, req)
	if err != nil {
		h.writeAuthzError(c, "check", err)
		return
	}
	c.JSON(http.StatusOK, AuthzCheckResponse{Allowed: allowed})
}

// AuthzBatchCheck POST /api/authz/batch-check
func (h *Handler) AuthzBatchCheck(c *gin.Context) {
	serviceID, ok := h.requireAuthzService(c)
	if !ok {
		return
	}

	var req authz.BatchReq
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	resp, err := h.authzEngine.BatchCheck(c.Request.Context(), serviceID, req)
	if err != nil {
		h.writeAuthzError(c, "batch-check", err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// AuthzScope POST /api/authz/scope
func (h *Handler) AuthzScope(c *gin.Context) {
	serviceID, ok := h.requireAuthzService(c)
	if !ok {
		return
	}

	var req authz.ScopeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	resp, err := h.authzEngine.Scope(c.Request.Context(), serviceID, req)
	if err != nil {
		h.writeAuthzError(c, "scope", err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// AuthzExplain POST /api/authz/explain
// 专供管理端（如 Hermes/Atlas 控制面）定位完整计算链路与辅助权限裁剪。
func (h *Handler) AuthzExplain(c *gin.Context) {
	callerServiceID, ok := h.requireAuthzService(c)
	if !ok {
		return
	}

	var req AuthzExplainRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	targetServiceID := req.ServiceID
	if targetServiceID == "" {
		targetServiceID = callerServiceID
	}
	if targetServiceID != callerServiceID && callerServiceID != "hermes" {
		h.authzError(c, autherrors.NewAccessDenied("cross-service explain is restricted to control plane"))
		return
	}

	resp, err := h.authzEngine.Explain(c.Request.Context(), targetServiceID, authz.ExplainReq{
		Actor:  req.Actor,
		App:    req.App,
		Scope:  req.Scope,
		Target: req.Target,
		Edges:  req.Edges,
	})
	if err != nil {
		h.writeAuthzError(c, "explain", err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// ==================== 前端直连自查接口（UAT 认证，仅限本人，禁传 edges） ====================

// AuthzSelfCheck POST /api/authz/self/check
func (h *Handler) AuthzSelfCheck(c *gin.Context) {
	sc, ok := h.requireSelfAuthz(c)
	if !ok {
		return
	}

	var req SelfCheckRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	allowed, err := h.authzEngine.Check(c.Request.Context(), sc.serviceID, authz.CheckReq{
		Actor:  sc.actor,
		App:    sc.app,
		Scope:  req.Scope,
		Target: req.Target,
	})
	if err != nil {
		h.writeAuthzError(c, "self-check", err)
		return
	}
	c.JSON(http.StatusOK, AuthzCheckResponse{Allowed: allowed})
}

// AuthzSelfBatchCheck POST /api/authz/self/batch-check
func (h *Handler) AuthzSelfBatchCheck(c *gin.Context) {
	sc, ok := h.requireSelfAuthz(c)
	if !ok {
		return
	}

	var req SelfBatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	resp, err := h.authzEngine.BatchCheck(c.Request.Context(), sc.serviceID, authz.BatchReq{
		Actor: sc.actor,
		App:   sc.app,
		Items: req.Items,
	})
	if err != nil {
		h.writeAuthzError(c, "self-batch-check", err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// AuthzSelfScopes POST /api/authz/self/scopes
// 返回当前登录用户在各 target 上可达的最小化 scope 列表（供前端菜单/按钮本地前缀匹配）。
func (h *Handler) AuthzSelfScopes(c *gin.Context) {
	sc, ok := h.requireSelfAuthz(c)
	if !ok {
		return
	}

	var req SelfScopesRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	resp, err := h.authzEngine.Scopes(c.Request.Context(), sc.serviceID, authz.ScopesReq{
		Actor:   sc.actor,
		App:     sc.app,
		Targets: req.Targets,
	})
	if err != nil {
		h.writeAuthzError(c, "self-scopes", err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// ==================== 内部鉴权与错误统一处理 ====================

func (h *Handler) requireAuthzService(c *gin.Context) (string, bool) {
	ct, err := h.clientTokenFromRequest(c)
	if err != nil {
		logger.Debugf("[Authz] verify CT failed: %v", err)
		h.authzError(c, autherrors.NewInvalidToken("invalid CT"))
		return "", false
	}
	if h.authzEngine == nil {
		h.authzError(c, errs.Unavailable(errors.New("authz engine is not ready")))
		return "", false
	}
	return ct.ClientID(), true
}

func (h *Handler) requireSelfAuthz(c *gin.Context) (selfAuthzContext, bool) {
	tokenStr := bearerToken(c.GetHeader(HeaderAuthorization))
	if tokenStr == "" || h.tokenSvc == nil {
		h.authzError(c, autherrors.NewInvalidToken("missing access token"))
		return selfAuthzContext{}, false
	}
	t, err := h.tokenSvc.Verify(c.Request.Context(), tokenStr)
	if err != nil {
		logger.Debugf("[Authz] verify UAT failed: %v", err)
		h.authzError(c, autherrors.NewInvalidToken("invalid access token"))
		return selfAuthzContext{}, false
	}
	uat, ok := t.(*pkgtoken.UserAccessToken)
	if !ok || uat.OpenID() == "" || uat.Audience() == "" {
		h.authzError(c, autherrors.NewInvalidToken("expected user access token"))
		return selfAuthzContext{}, false
	}
	if h.authzEngine == nil {
		h.authzError(c, errs.Unavailable(errors.New("authz engine is not ready")))
		return selfAuthzContext{}, false
	}

	sc := selfAuthzContext{
		serviceID: uat.Audience(),
		actor:     "user:" + uat.OpenID(),
	}
	if cli := uat.ClientID(); cli != "" {
		sc.app = "app:" + cli
	}
	return sc, true
}

func (h *Handler) writeAuthzError(c *gin.Context, op string, err error) {
	if errors.Is(err, authz.ErrInvalidInput) {
		h.authzError(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	logger.Warnf("[Authz] %s failed: %v", op, err)
	h.authzError(c, err)
}

func (h *Handler) authzError(c *gin.Context, err error) {
	authErr := autherrors.Resolve(c, err)
	c.JSON(authErr.HTTPStatus, authErr)
}
