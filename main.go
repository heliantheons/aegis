package main

import (
	"context"
	"fmt"
	"os"

	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/heliantheons/aegis-go/guard"
	"github.com/heliantheons/aegis/auth"
	aegisconfig "github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/middleware"
	hermesrpc "github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/config"
	"github.com/heliantheons/common/logger"
	commonnacos "github.com/heliantheons/common/nacos"
	"github.com/heliantheons/common/observability"
	pkgredis "github.com/heliantheons/common/redis"
)

func main() {
	config.LoadAegis()
	logger.InitWithConfig(logger.Config{
		Format: config.GetLogFormat(),
		Level:  config.GetLogLevel(),
		Debug:  config.IsDebug(),
	})
	defer logger.Sync()
	defer initTracing()()

	if nacosCfg, enabled := aegisconfig.GetNacosConfig(); enabled {
		nacosClient, err := commonnacos.New(nacosCfg, nil)
		if err != nil {
			logger.Fatalf("初始化 Nacos 配置客户端失败: %v", err)
		}
		defer nacosClient.Close()
		aegisconfig.Cfg().OnChange(func(changes []config.Change) {
			keys := make([]string, 0, len(changes))
			for _, change := range changes {
				keys = append(keys, change.Key)
			}
			logger.Infof("Nacos 配置热更新生效: %v", keys)
		})
		if err := nacosClient.Bind(context.Background(), func(format string, content []byte) error {
			_, applyErr := aegisconfig.Cfg().ApplyOverlay(format, content)
			return applyErr
		}); err != nil {
			logger.Warnf("Nacos 初始配置同步降级，继续使用本地配置并保持监听: %v", err)
		}
	}

	if err := aegisconfig.Validate(); err != nil {
		logger.Fatalf("Aegis 配置校验失败: %v", err)
	}

	hermesAddr := os.Getenv("HERMES_GRPC_ADDR")
	if hermesAddr == "" {
		hermesAddr = "hermes:50051"
	}
	conn, err := grpc.NewClient(
		hermesAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithStatsHandler(observability.GRPCClientStatsHandler()),
	)
	if err != nil {
		logger.Fatalf("连接 hermes gRPC 失败: %v", err)
	}
	defer conn.Close()

	client := hermesrpc.New(conn)

	if err := initTokenManager(); err != nil {
		logger.Fatalf("初始化 Aegis token manager 失败: %v", err)
	}

	redisURL := aegisconfig.Cfg().GetString("redis.url")
	if redisURL == "" {
		redisURL = "redis://localhost:6379/0"
	}
	redis, err := pkgredis.NewClient(redisURL)
	if err != nil {
		logger.Fatalf("连接 Redis 失败: %v", err)
	}
	logger.Infof("[Auth] Redis 连接成功")

	cacheManager := cache.NewManager(client, redis)
	aegisHandler, err := initializeAegis(client, cacheManager)
	if err != nil {
		logger.Fatalf("初始化 aegis 失败: %v", err)
	}

	if !config.IsDebug() {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(observability.GinMiddleware("aegis")...)
	r.Use(gin.Recovery())
	r.RedirectTrailingSlash = false

	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})
	r.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))

	loginOrigins := aegisconfig.GetCORSOrigins()
	corsOptions := middleware.CORSOptions{
		ResolveOrigin:    middleware.AllowedOrigins(loginOrigins),
		AllowCredentials: true,
	}
	cookieProtection := middleware.ProtectCookieRequests(loginOrigins)

	api := r.Group("/api")
	registerAuthRoutes(api, aegisHandler, corsOptions, cookieProtection)

	if err := registerAccountRoutes(api, aegisHandler, aegisconfig.GetIrisAudience()); err != nil {
		logger.Fatalf("初始化 Iris 鉴权中间件失败: %v", err)
	}

	addr := fmt.Sprintf(":%d", config.GetServerPort())
	logger.Infof("aegis 服务启动: %s", addr)
	if err := r.Run(addr); err != nil {
		logger.Fatalf("服务启动失败: %v", err)
	}
}

func initTracing() func() {
	shutdown, err := observability.Init(context.Background(), observability.Config{ServiceName: "aegis"})
	if err != nil {
		logger.Warnf("初始化 OpenTelemetry 失败，链路追踪保持降级: %v", err)
	}
	return shutdown
}

func initTokenManager() error {
	endpoint := aegisconfig.GetIssuer()
	audience := aegisconfig.GetIrisAudience()
	seed, err := aegisconfig.GetIrisSecretKeyBytes()
	if err != nil {
		return fmt.Errorf("加载 Iris 服务密钥: %w", err)
	}
	return configureProfileTokenManager(endpoint, audience, seed)
}

func configureProfileTokenManager(endpoint, audience string, seed []byte) error {
	return guard.NewServiceTokenManager(endpoint, audience, seed)
}

func registerAuthRoutes(api *gin.RouterGroup, aegisHandler *auth.Handler, corsOptions middleware.CORSOptions, cookieProtection gin.HandlerFunc) {
	publicOptions := middleware.CORSOptions{
		ResolveOrigin: middleware.AnyOrigin,
		AllowMethods:  []string{"GET", "OPTIONS"},
	}
	public := api.Group("", middleware.Preflight(publicOptions), middleware.CORS(publicOptions))
	public.GET("/.well-known/openid-configuration", aegisHandler.Discovery)
	public.GET("/jwks", aegisHandler.JWKS)
	public.GET("/pubkeys", aegisHandler.PublicKeys)
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks", "/pubkeys"} {
		public.OPTIONS(path)
	}
	protocol := api.Group("", middleware.Preflight(middleware.CORSOptions{
		ResolveOrigin: middleware.AnyOrigin,
		AllowMethods:  []string{"POST", "OPTIONS"},
	}), middleware.NoStore)
	protocol.POST("/token", aegisHandler.Token)
	protocol.POST("/revoke", aegisHandler.Revoke)
	protocol.OPTIONS("/token")
	protocol.OPTIONS("/revoke")

	profile := aegisHandler.Profile()
	sessions := api.Group("", middleware.Preflight(corsOptions), middleware.CORS(corsOptions), middleware.NoStore, cookieProtection)
	sessions.POST("/authorize", middleware.NoReferrer, aegisHandler.Authorize)
	sessions.OPTIONS("/authorize")
	authRoutes := []struct {
		method, path string
		handler      gin.HandlerFunc
	}{
		{"GET", "/connections", aegisHandler.GetConnections},
		{"GET", "/context", aegisHandler.GetContext},
		{"POST", "/login", aegisHandler.Login},
		{"POST", "/idps", aegisHandler.IDPs},
		{"GET", "/binding", aegisHandler.GetIdentifyContext},
		{"POST", "/binding", aegisHandler.ConfirmIdentify},
		{"POST", "/challenge", aegisHandler.InitiateChallenge},
		{"POST", "/challenge/:cid", aegisHandler.ContinueChallenge},
		{"POST", "/password", profile.BeginPasswordReset},
		{"POST", "/password/:uid", profile.FinishPasswordReset},
		{"POST", "/logout", aegisHandler.Logout},
		{"GET", "/logout", aegisHandler.LogoutGET},
	}
	registered := make(map[string]bool)
	for _, route := range authRoutes {
		sessions.Handle(route.method, route.path, route.handler)
		if !registered[route.path] {
			sessions.OPTIONS(route.path)
			registered[route.path] = true
		}
	}
	api.GET("/idps/:connection/callback", middleware.NoStore, middleware.NoReferrer, aegisHandler.OAuthCallback)
	api.POST("/check", middleware.NoStore, aegisHandler.Check)
	authzGroup := api.Group("/authz", middleware.NoStore)
	authzGroup.POST("/check", aegisHandler.AuthzCheck)
	authzGroup.POST("/batch-check", aegisHandler.AuthzBatchCheck)
	authzGroup.POST("/scope", aegisHandler.AuthzScope)
	authzGroup.POST("/explain", aegisHandler.AuthzExplain)

	selfAuthzCORS := middleware.CORSOptions{
		ResolveOrigin: middleware.AnyOrigin,
		AllowMethods:  []string{"POST", "OPTIONS"},
	}
	selfAuthz := api.Group("/authz/self", middleware.Preflight(selfAuthzCORS), middleware.CORS(selfAuthzCORS), middleware.NoStore)
	for _, path := range []string{"/check", "/batch-check", "/scopes"} {
		selfAuthz.OPTIONS(path)
	}
	selfAuthz.POST("/check", aegisHandler.AuthzSelfCheck)
	selfAuthz.POST("/batch-check", aegisHandler.AuthzSelfBatchCheck)
	selfAuthz.POST("/scopes", aegisHandler.AuthzSelfScopes)
}

func registerAccountRoutes(api *gin.RouterGroup, aegisHandler *auth.Handler, audience string) error {
	irisGuard, err := guard.NewGin(audience)
	if err != nil {
		return err
	}
	profile := aegisHandler.Profile()
	accounts := api.Group("", middleware.NoStore, irisGuard.Require())
	userRoutes := []struct {
		method, path string
		handler      gin.HandlerFunc
	}{
		{"GET", "/profile", profile.GetProfile},
		{"PATCH", "/profile", profile.UpdateProfile},
		{"PUT", "/email", profile.UpdateEmail},
		{"PUT", "/phone", profile.UpdatePhone},
		{"DELETE", "/phone", profile.DeletePhone},
		{"GET", "/identities", profile.ListIdentities},
		{"POST", "/identities/:idp", profile.BindIdentity},
		{"DELETE", "/identities/:idp", profile.UnbindIdentity},
		{"GET", "/mfa", profile.GetMFAStatus},
		{"POST", "/mfa", profile.SetupMFA},
		{"POST", "/mfa/:uid", profile.CompleteMFA},
		{"PATCH", "/mfa", profile.UpdateMFA},
		{"DELETE", "/mfa", profile.DeleteMFA},
	}
	for _, route := range userRoutes {
		accounts.Handle(route.method, route.path, route.handler)
	}
	return nil
}
