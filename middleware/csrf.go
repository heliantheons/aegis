package middleware

import (
	"mime"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
)

// ProtectCookieRequests 统一保护使用浏览器自动携带 Cookie 的状态变更接口。
// 信任来自服务配置；浏览器请求必须提供可信 Origin、同源 Fetch Metadata 或可信 Referer。
// 无 Origin 且无 Fetch Metadata 的 application/json 请求视为非浏览器客户端（如小程序/原生应用）直接放行，
// 因为浏览器无法在不经 CORS 预检（必带 Origin）的情况下跨站发送 application/json 请求。
func ProtectCookieRequests(trustedOrigins []string) gin.HandlerFunc {
	trusted := make([]string, 0, len(trustedOrigins))
	for _, origin := range trustedOrigins {
		if normalized := normalizeOrigin(origin); normalized != "" {
			trusted = append(trusted, normalized)
		}
	}
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}
		if !trustedCookieRequest(c, trusted) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Next()
	}
}

func trustedCookieRequest(c *gin.Context, trusted []string) bool {
	if len(trusted) == 0 {
		return false
	}
	if origin := c.GetHeader(headerOrigin); origin != "" {
		return containsOrigin(trusted, origin)
	}
	fetchSite := c.GetHeader(headerSecFetchSite)
	if fetchSite == fetchSiteCrossSite {
		return false
	}
	if fetchSite == fetchSiteSameOrigin {
		return true
	}
	if isNonBrowserJSONRequest(c, fetchSite) {
		return true
	}
	if referer, err := url.Parse(c.GetHeader(headerReferer)); err == nil && referer != nil && referer.User == nil {
		return containsOrigin(trusted, referer.Scheme+"://"+referer.Host)
	}
	return false
}

func isNonBrowserJSONRequest(c *gin.Context, fetchSite string) bool {
	if fetchSite != "" || c.GetHeader(headerSecFetchMode) != "" || c.GetHeader(headerSecFetchDest) != "" {
		return false
	}
	raw := c.GetHeader(headerContentType)
	if raw == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	return err == nil && mediaType == mediaTypeJSON
}

func containsOrigin(origins []string, origin string) bool {
	for _, candidate := range origins {
		if candidate == origin {
			return true
		}
	}
	normalized := normalizeOrigin(origin)
	if normalized == "" {
		return false
	}
	for _, candidate := range origins {
		if candidate == normalized {
			return true
		}
	}
	return false
}
