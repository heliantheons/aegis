package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// OriginResolver 返回允许写入响应的 Origin，空字符串表示不开放跨域读取。
type OriginResolver func(string) string

// CORSOptions 按来源、凭证和方法组合跨域行为，与认证协议无关。
type CORSOptions struct {
	ResolveOrigin    OriginResolver
	AllowCredentials bool
	AllowMethods     []string // 仅用于预检响应。
}

// AnyOrigin 允许任意来源读取不携带凭证的响应。
func AnyOrigin(_ string) string { return wildcard }

// CORS 校验实际请求的来源并设置跨域响应头。
func CORS(options CORSOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		if origin := c.GetHeader(headerOrigin); origin != "" && !setCORSHeaders(c, &options, origin) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Next()
	}
}

// Preflight 处理完整的 CORS 预检；其他请求继续交给后续中间件。
func Preflight(options CORSOptions) gin.HandlerFunc {
	methods := defaultAllowMethods
	if len(options.AllowMethods) > 0 {
		methods = strings.Join(options.AllowMethods, ", ")
	}
	return func(c *gin.Context) {
		origin := c.GetHeader(headerOrigin)
		if c.Request.Method != http.MethodOptions || origin == "" || c.GetHeader(headerAccessControlRequestMethod) == "" {
			c.Next()
			return
		}
		if !setCORSHeaders(c, &options, origin) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Header(headerAccessControlAllowMethods, methods)
		c.Header(headerAccessControlAllowHeaders, defaultAllowHeaders)
		c.Header(headerAccessControlMaxAge, defaultMaxAge)
		c.AbortWithStatus(http.StatusNoContent)
	}
}

func setCORSHeaders(c *gin.Context, options *CORSOptions, origin string) bool {
	allowedOrigin := ""
	if options.ResolveOrigin != nil {
		allowedOrigin = options.ResolveOrigin(origin)
	}
	if allowedOrigin != wildcard || options.AllowCredentials {
		c.Writer.Header().Add(headerVary, headerOrigin)
	}
	if allowedOrigin == "" || (options.AllowCredentials && (allowedOrigin == wildcard || normalizeOrigin(origin) == "")) {
		return false
	}
	c.Header(headerAccessControlAllowOrigin, allowedOrigin)
	c.Header(headerAccessControlExposeHeaders, defaultExposeHeaders)
	if options.AllowCredentials {
		c.Header(headerAccessControlAllowCredentials, corsAllowCredentials)
	}
	return true
}

// AllowOrigin applies the verified client's noncredentialed actual-response policy.
func AllowOrigin(c *gin.Context, origins []string) bool {
	origin := c.GetHeader(headerOrigin)
	if origin == "" {
		return true
	}
	c.Writer.Header().Add(headerVary, headerOrigin)
	normalized := normalizeOrigin(origin)
	if normalized != "" {
		for _, allowed := range origins {
			if allowed == wildcard || allowed == normalized || normalizeOrigin(allowed) == normalized {
				c.Header(headerAccessControlAllowOrigin, origin)
				c.Header(headerAccessControlExposeHeaders, defaultExposeHeaders)
				return true
			}
		}
	}
	c.AbortWithStatus(http.StatusForbidden)
	return false
}
