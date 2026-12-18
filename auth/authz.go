package auth

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authz"
	"github.com/heliantheons/common/logger"
)

// AuthzCheckResponse 单点可达性检查响应（运行时绝不返回链路）。
type AuthzCheckResponse struct {
	Allowed bool `json:"allowed"`
}

// AuthzBatchResponse 批量可达性检查响应。
type AuthzBatchResponse struct {
	Results []bool `json:"results"`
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

// SetAuthzEngine 注入新一代图与位图权限引擎（nil 表示未启用，调用一律 fail-closed）。
func (h *Handler) SetAuthzEngine(engine *authz.Engine) {
	h.authzEngine = engine
}

// AuthzCheck POST /api/authz/check
func (h *Handler) AuthzCheck(c *gin.Context) {
	serviceID, ok := h.requireAuthzService(c)
	if !ok {
		return
	}

	var req authz.CheckReq
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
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
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	results, err := h.authzEngine.BatchCheck(c.Request.Context(), serviceID, req)
	if err != nil {
		h.writeAuthzError(c, "batch-check", err)
		return
	}
	c.JSON(http.StatusOK, AuthzBatchResponse{Results: results})
}

// AuthzScope POST /api/authz/scope
func (h *Handler) AuthzScope(c *gin.Context) {
	serviceID, ok := h.requireAuthzService(c)
	if !ok {
		return
	}

	var req authz.ScopeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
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
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}

	targetServiceID := req.ServiceID
	if targetServiceID == "" {
		targetServiceID = callerServiceID
	}
	if targetServiceID != callerServiceID && callerServiceID != "hermes" {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "forbidden",
			"message": "cross-service explain is restricted to control plane",
		})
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

func (h *Handler) requireAuthzService(c *gin.Context) (string, bool) {
	ct, err := h.clientTokenFromRequest(c)
	if err != nil {
		logger.Debugf("[Authz] verify CT failed: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":   "unauthorized",
			"message": "invalid CT",
		})
		return "", false
	}
	if h.authzEngine == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":   "authz_unavailable",
			"message": "authz engine is not ready",
		})
		return "", false
	}
	return ct.ClientID(), true
}

func (h *Handler) writeAuthzError(c *gin.Context, op string, err error) {
	if errors.Is(err, authz.ErrInvalidInput) {
		h.errorResponse(c, autherrors.NewInvalidRequest(err.Error()))
		return
	}
	logger.Warnf("[Authz] %s failed: %v", op, err)
	c.JSON(http.StatusInternalServerError, gin.H{
		"error":   "internal_error",
		"message": "authz " + op + " failed",
	})
}
