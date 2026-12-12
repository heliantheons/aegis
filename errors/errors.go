// Package errors provides protocol-level error types and HTTP boundary resolution for Aegis.
// nolint:revive // This package name is intentional for semantic clarity within the auth module.
package errors

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/heliantheons/common/errs"
)

// ==================== 错误码常量 ====================

const (
	// 400 Bad Request
	CodeInvalidRequest     = "invalid_request"
	CodeInvalidGrant       = "invalid_grant"
	CodeInvalidScope       = "invalid_scope"
	CodeInvalidClient      = "invalid_client"
	CodeInvalidCredentials = "invalid_credentials"
	CodeClientNotFound     = "client_not_found"
	CodeServiceNotFound    = "service_not_found"

	// 401 Unauthorized
	CodeInvalidToken = "invalid_token"

	// 403 Forbidden
	CodeAccessDenied = "access_denied"

	// Flow 相关错误
	CodeFlowNotFound = "flow_not_found"
	CodeFlowExpired  = "flow_expired"
	CodeFlowInvalid  = "flow_invalid"

	// 422 Unprocessable Entity
	CodeChallengeExpired = "challenge_expired"

	// 426 Upgrade Required
	CodeNoConnectionAvailable = "no_connection_available"

	// 428 Precondition Required
	CodeIdentityRequired = "identity_required"

	// 429 Too Many Requests
	CodeRateLimited = "rate_limited"

	// 5xx Server Error
	CodeServerError = "server_error"
)

// AuthError 承载 OAuth / AuthFlow 协议层的客户端错误与附加数据。
// 5xx 服务端故障不通过 AuthError 直接构造，而是交给 common/errs 在边界统一分类、记录与脱敏。
type AuthError struct {
	HTTPStatus  int            `json:"-"`
	Code        string         `json:"error"`
	Description string         `json:"error_description,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// New 创建一个带显式 HTTP 状态码与协议错误码的 AuthError。
func New(status int, code, description string) *AuthError {
	return &AuthError{
		HTTPStatus:  status,
		Code:        code,
		Description: description,
	}
}

// Resolve 在 HTTP 边界将任意 error 翻译为客户端安全的 AuthError，并完成可观测性记录。
//   - 4xx *AuthError 保留 OAuth/AuthFlow 协议错误码、公开描述与附加数据；
//   - 其他错误（含 *errs.Error、gRPC/context 错误、普通 error 以及任何 5xx *AuthError）
//     统一交给 common/errs 分类、记录 Span/c.Errors 并强制脱敏。
func Resolve(c *gin.Context, err error) *AuthError {
	if err == nil {
		return nil
	}
	var authErr *AuthError
	if errors.As(err, &authErr) && authErr != nil && authErr.HTTPStatus < http.StatusInternalServerError {
		return authErr
	}
	e := errs.From(err)
	ctx := context.Background()
	if c != nil && c.Request != nil {
		ctx = c.Request.Context()
	}
	errs.Record(ctx, nil, e)
	code := e.Kind.String()
	if e.Kind.IsServer() {
		if c != nil {
			c.Errors = append(c.Errors, &gin.Error{Err: e, Type: gin.ErrorTypePrivate})
		}
		code = CodeServerError
	}
	return New(e.HTTPStatus(), code, e.PublicMessage())
}

// Is 检查错误链中是否包含指定协议错误码的 AuthError。
func Is(err error, code string) bool {
	if err == nil {
		return false
	}
	var authErr *AuthError
	if errors.As(err, &authErr) && authErr != nil {
		return authErr.Code == code
	}
	return false
}

// ==================== 400 / 401 / 403 客户端协议错误 ====================

func NewInvalidRequest(description string) *AuthError {
	return New(http.StatusBadRequest, CodeInvalidRequest, description)
}

func NewInvalidRequestf(format string, args ...any) *AuthError {
	return newf(http.StatusBadRequest, CodeInvalidRequest, format, args...)
}

func NewInvalidGrant(description string) *AuthError {
	return New(http.StatusBadRequest, CodeInvalidGrant, description)
}

func NewInvalidScope(description string) *AuthError {
	return New(http.StatusBadRequest, CodeInvalidScope, description)
}

func NewInvalidClient(description string) *AuthError {
	return New(http.StatusUnauthorized, CodeInvalidClient, description)
}

func NewInvalidCredentials(description string) *AuthError {
	return New(http.StatusUnauthorized, CodeInvalidCredentials, description)
}

func NewInvalidToken(description string) *AuthError {
	return New(http.StatusUnauthorized, CodeInvalidToken, description)
}

func NewAccessDenied(description string) *AuthError {
	return New(http.StatusForbidden, CodeAccessDenied, description)
}

func NewAccessDeniedf(format string, args ...any) *AuthError {
	return newf(http.StatusForbidden, CodeAccessDenied, format, args...)
}

func NewClientNotFound(description string) *AuthError {
	return New(http.StatusBadRequest, CodeClientNotFound, description)
}

func NewClientNotFoundf(format string, args ...any) *AuthError {
	return newf(http.StatusBadRequest, CodeClientNotFound, format, args...)
}

func NewServiceNotFoundf(format string, args ...any) *AuthError {
	return newf(http.StatusBadRequest, CodeServiceNotFound, format, args...)
}

// ==================== Flow / Challenge / 限流协议错误 ====================

// NewFlowNotFound 表示 Session/Cookie 丢失或 Flow 不存在（412）。
func NewFlowNotFound(description string) *AuthError {
	return New(http.StatusPreconditionFailed, CodeFlowNotFound, description)
}

// NewFlowExpired 表示 Flow 生命周期已过期（408）。
func NewFlowExpired(description string) *AuthError {
	return New(http.StatusRequestTimeout, CodeFlowExpired, description)
}

// NewFlowInvalid 表示 Flow 当前状态不允许此操作（409）。
func NewFlowInvalid(description string) *AuthError {
	return New(http.StatusConflict, CodeFlowInvalid, description)
}

// NewChallengeExpired 表示 Challenge 过期或不存在（422）。
func NewChallengeExpired(description string) *AuthError {
	return New(http.StatusUnprocessableEntity, CodeChallengeExpired, description)
}

// NewNoConnectionAvailable 表示应用未配置可用登录方式（426）。
func NewNoConnectionAvailable(description string) *AuthError {
	if description == "" {
		description = "no login method configured for this application"
	}
	return New(http.StatusUpgradeRequired, CodeNoConnectionAvailable, description)
}

// NewIdentityRequired 表示用户缺少服务要求的身份绑定（428）。
func NewIdentityRequired(missing []string) *AuthError {
	err := New(http.StatusPreconditionRequired, CodeIdentityRequired, "user must bind required identity")
	if len(missing) > 0 {
		err.Data = map[string]any{
			"required": missing,
		}
	}
	return err
}

// NewTooManyRequests 创建限流错误，retryAfter 为需要等待的秒数（429）。
func NewTooManyRequests(retryAfter int) *AuthError {
	err := New(http.StatusTooManyRequests, CodeRateLimited, "rate limit exceeded")
	err.Data = map[string]any{
		"retry_after": retryAfter,
	}
	return err
}

// ==================== AuthError 方法 ====================

// Error 实现 error 接口。
func (e *AuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return e.Code
}

// GetHTTPStatus 获取 HTTP 状态码。
func (e *AuthError) GetHTTPStatus() int {
	return e.HTTPStatus
}

// GetCode 获取错误码。
func (e *AuthError) GetCode() string {
	return e.Code
}

// GetDescription 获取错误描述。
func (e *AuthError) GetDescription() string {
	return e.Description
}

// GetData 获取附加数据。
func (e *AuthError) GetData() map[string]any {
	return e.Data
}

func newf(status int, code, format string, args ...any) *AuthError {
	return &AuthError{
		HTTPStatus:  status,
		Code:        code,
		Description: fmt.Sprintf(format, args...),
	}
}
