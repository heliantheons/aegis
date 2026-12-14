package middleware

const (
	// HTTP 请求/响应头
	headerOrigin                        = "Origin"
	headerReferer                       = "Referer"
	headerVary                          = "Vary"
	headerContentType                   = "Content-Type"
	headerCacheControl                  = "Cache-Control"
	headerPragma                        = "Pragma"
	headerReferrerPolicy                = "Referrer-Policy"
	headerSecFetchSite                  = "Sec-Fetch-Site"
	headerSecFetchMode                  = "Sec-Fetch-Mode"
	headerSecFetchDest                  = "Sec-Fetch-Dest"
	headerAccessControlRequestMethod    = "Access-Control-Request-Method"
	headerAccessControlAllowOrigin      = "Access-Control-Allow-Origin"
	headerAccessControlAllowMethods     = "Access-Control-Allow-Methods"
	headerAccessControlAllowHeaders     = "Access-Control-Allow-Headers"
	headerAccessControlAllowCredentials = "Access-Control-Allow-Credentials"
	headerAccessControlExposeHeaders    = "Access-Control-Expose-Headers"
	headerAccessControlMaxAge           = "Access-Control-Max-Age"

	// Fetch Metadata 取值
	fetchSiteCrossSite  = "cross-site"
	fetchSiteSameOrigin = "same-origin"

	// 媒体类型与响应策略
	mediaTypeJSON        = "application/json"
	cacheControlNoStore  = "no-store"
	pragmaNoCache        = "no-cache"
	referrerPolicyNoRef  = "no-referrer"
	corsAllowCredentials = "true"

	// CORS 默认配置
	wildcard             = "*"
	defaultAllowMethods  = "GET, POST, PUT, DELETE, OPTIONS, PATCH"
	defaultAllowHeaders  = "Content-Type, Authorization, X-Challenge-Token, X-Requested-With, traceparent, tracestate, baggage"
	defaultExposeHeaders = "Location, WWW-Authenticate, X-Trace-ID"
	defaultMaxAge        = "86400"
)
