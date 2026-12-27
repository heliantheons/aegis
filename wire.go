package main

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"
	"time"

	"github.com/heliantheons/aegis-go/utilities/key"
	"github.com/heliantheons/aegis/auth"
	"github.com/heliantheons/aegis/config"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticate"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/captcha"
	"github.com/heliantheons/aegis/internal/authenticator/factor"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authenticator/idp/alipay"
	"github.com/heliantheons/aegis/internal/authenticator/idp/github"
	"github.com/heliantheons/aegis/internal/authenticator/idp/google"
	"github.com/heliantheons/aegis/internal/authenticator/idp/passkey"
	"github.com/heliantheons/aegis/internal/authenticator/idp/password"
	"github.com/heliantheons/aegis/internal/authenticator/idp/tt"
	"github.com/heliantheons/aegis/internal/authenticator/idp/wechat"
	"github.com/heliantheons/aegis/internal/authenticator/vchan"
	"github.com/heliantheons/aegis/internal/authenticator/webauthn"
	"github.com/heliantheons/aegis/internal/authorize"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/challenge"
	"github.com/heliantheons/aegis/internal/events"
	internalmail "github.com/heliantheons/aegis/internal/mail"
	internalmfa "github.com/heliantheons/aegis/internal/mfa"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/internal/provision"
	"github.com/heliantheons/aegis/internal/token"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/aegis/profile"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/async"
	"github.com/heliantheons/common/crypto/asymmetric"
	commoneventing "github.com/heliantheons/common/eventing"
	"github.com/heliantheons/common/logger"
	"github.com/heliantheons/common/mail"
)

func initializeAegis(hermesClient *hermes.Client, cacheManager *cache.Manager) (*auth.Handler, error) {
	if hermesClient == nil {
		return nil, fmt.Errorf("hermes client is required")
	}
	if cacheManager == nil {
		return nil, fmt.Errorf("cache manager is required")
	}
	if err := warmupRequiredKeys(cacheManager); err != nil {
		return nil, fmt.Errorf("加载必需密钥失败: %w", err)
	}

	pool, err := async.NewPool(64)
	if err != nil {
		return nil, err
	}

	domainSign, domainVerify, serviceKey, appVerify, serviceVerify := initKeyProviders(cacheManager)
	tokenSvc := token.NewService(cacheManager, domainSign, domainVerify, serviceKey, appVerify, pool)
	tokenSvc.SetServiceVerifyProvider(serviceVerify)
	logger.Info("[Auth] Token Service 初始化完成")

	emailSender, err := initMailSender()
	if err != nil {
		return nil, err
	}
	webauthnSvc, captchaVerifier, err := initProviders(cacheManager, hermesClient)
	if err != nil {
		return nil, err
	}

	ac := aegisac.NewManager(cacheManager.Redis())
	logger.Info("[Auth] 访问控制管理器初始化完成")

	opaqueSeed, err := config.GetOPAQUEMasterKeyBytes()
	if err != nil {
		return nil, fmt.Errorf("加载 OPAQUE 主密钥失败: %w", err)
	}
	opaqueSvc, err := opaque.NewServiceFromSeed(opaqueSeed, hermesClient, cacheManager)
	if err != nil {
		return nil, fmt.Errorf("初始化 OPAQUE 服务失败: %w", err)
	}
	logger.Info("[Auth] OPAQUE 密码服务初始化完成")

	mfaSvc := internalmfa.NewService(hermesClient, cacheManager, webauthnSvc)
	userService := user.NewService(cacheManager, hermesClient)

	registry := initRegistry(userService, cacheManager, emailSender, mfaSvc.TOTP(), webauthnSvc, captchaVerifier, opaqueSvc, ac, tokenSvc)

	provisionSvc := provision.NewService(cacheManager)
	authenticateSvc := authenticate.NewService(cacheManager, ac)
	authorizeSvc := authorize.NewService(cacheManager, hermesClient, userService, tokenSvc, 5*time.Minute)
	challengeSvc := challenge.NewService(cacheManager, registry, ac)
	profileHandler := profile.NewHandler(hermesClient, mfaSvc, opaqueSvc, tokenSvc, cacheManager, config.GetIrisAudience())

	eventPublisher, err := initEventPublisher(pool, tokenSvc)
	if err != nil {
		return nil, err
	}

	handler := auth.NewHandler(authenticateSvc, authorizeSvc, challengeSvc, userService, provisionSvc, tokenSvc, profileHandler, pool)
	handler.SetEventPublisher(eventPublisher)
	logger.Info("[Auth] 模块初始化完成")
	return handler, nil
}

func warmupRequiredKeys(cacheManager *cache.Manager) error {
	if _, err := cacheManager.GetSSOKeys(); err != nil {
		return fmt.Errorf("加载 SSO 密钥: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := cacheManager.GetService(ctx, config.GetIrisAudience()); err != nil {
		return fmt.Errorf("加载 Iris 服务密钥: %w", err)
	}
	return nil
}

type keySelector func(cache.Key) []byte

func selectPrivateKey(k cache.Key) []byte { return k.PrivateKey }
func selectPublicKey(k cache.Key) []byte  { return k.PublicKey }
func selectSecretKey(k cache.Key) []byte  { return k.SecretKey }

func extractKeys(keys []cache.Key, sel keySelector) [][]byte {
	result := make([][]byte, len(keys))
	for i, k := range keys {
		result[i] = sel(k)
	}
	return result
}

func domainKeyProvider(cm *cache.Manager, ssoID string, sel keySelector) key.MultiOf {
	return func(ctx context.Context, clientID string) ([][]byte, error) {
		if clientID == ssoID {
			k, err := cm.GetSSOKeys()
			if err != nil {
				return nil, err
			}
			return extractKeys(k.Keys, sel), nil
		}
		app, err := cm.GetApplication(ctx, clientID)
		if err != nil {
			return nil, fmt.Errorf("get application: %w", err)
		}
		domain, err := cm.GetDomain(ctx, app.DomainID)
		if err != nil {
			return nil, fmt.Errorf("get domain: %w", err)
		}
		return extractKeys(domain.Keys.Keys, sel), nil
	}
}

func initKeyProviders(cm *cache.Manager) (key.MultiOf, key.MultiOf, key.MultiOf, key.MultiOf, key.MultiOf) {
	domainSign := domainKeyProvider(cm, token.SSOClientID, selectPrivateKey)
	domainVerify := domainKeyProvider(cm, token.SSOClientID, selectPublicKey)

	serviceKey := key.MultiOf(func(ctx context.Context, audience string) ([][]byte, error) {
		if audience == token.SSOAudience {
			k, err := cm.GetSSOKeys()
			if err != nil {
				return nil, err
			}
			return extractKeys(k.Keys, selectSecretKey), nil
		}
		svc, err := cm.GetService(ctx, audience)
		if err != nil {
			return nil, fmt.Errorf("get service: %w", err)
		}
		return extractKeys(svc.Keys.Keys, selectSecretKey), nil
	})

	appVerify := key.MultiOf(func(ctx context.Context, clientID string) ([][]byte, error) {
		app, err := cm.GetApplication(ctx, clientID)
		if err != nil {
			return nil, fmt.Errorf("get application: %w", err)
		}
		return extractKeys(app.Keys.Keys, selectPublicKey), nil
	})

	serviceVerify := key.MultiOf(func(ctx context.Context, serviceID string) ([][]byte, error) {
		svc, err := cm.GetService(ctx, serviceID)
		if err != nil {
			return nil, fmt.Errorf("get service: %w", err)
		}
		return extractKeys(svc.Keys.Keys, selectPublicKey), nil
	})

	return domainSign, domainVerify, serviceKey, appVerify, serviceVerify
}

// initProviders 初始化底层认证能力（WebAuthn、Captcha）
func initProviders(cacheManager *cache.Manager, hermesClient *hermes.Client) (*webauthn.Service, captcha.Verifier, error) {
	webauthnSvc, err := webauthn.NewService(cacheManager, hermesClient)
	if err != nil {
		return nil, nil, fmt.Errorf("init webauthn service: %w", err)
	}
	logger.Info("[Auth] WebAuthn 初始化完成")

	// Captcha
	captchaVerifier, err := initCaptchaVerifier()
	if err != nil {
		return nil, nil, fmt.Errorf("init captcha verifier: %w", err)
	}
	logger.Infof("[Auth] Captcha 验证器初始化完成: provider=%s", captchaVerifier.GetProvider())

	return webauthnSvc, captchaVerifier, nil
}

// initRegistry 初始化全局 Registry（注册胶水层 Authenticator）
func initRegistry(userSvc *user.Service, cacheManager *cache.Manager, emailSender factor.EmailSender, totpVerifier factor.TOTPVerifier, webauthnSvc *webauthn.Service, captchaVerifier captcha.Verifier, opaqueSvc *opaque.Service, ac *aegisac.Manager, tokenVerifier authenticate.ChallengeTokenVerifier) *authenticator.Registry {
	registry := authenticator.NewRegistry()

	// ==================== IDP Authenticators ====================

	registerIDP := func(p idp.Provider) {
		registry.Register(authenticate.NewIDPAuthenticator(p))
	}

	registerIDP(wechat.NewMPProvider(cacheManager))
	registerIDP(tt.NewMPProvider(cacheManager))
	registerIDP(alipay.NewMPProvider(cacheManager))
	registerIDP(github.NewProvider(cacheManager))
	registerIDP(google.NewProvider(cacheManager))

	registerIDP(password.NewProvider(idp.TypeUser, userSvc, opaqueSvc))
	registerIDP(password.NewProvider(idp.TypeStaff, userSvc, opaqueSvc))
	registerIDP(passkey.NewProvider(webauthnSvc))
	logger.Info("[Auth] Passkey IDP 注册完成")

	// ==================== VChan Authenticators ====================

	registry.Register(authenticate.NewVChanAuthenticator(vchan.NewCaptchaProvider(captchaVerifier)))

	// ==================== Factor Authenticators ====================

	registry.Register(authenticate.NewFactorAuthenticator(factor.NewEmailOTPProvider(emailSender, cacheManager), ac, tokenVerifier))

	registry.Register(authenticate.NewFactorAuthenticator(factor.NewTOTPFactor(totpVerifier), ac, tokenVerifier))

	registry.Register(authenticate.NewFactorAuthenticator(factor.NewWebAuthnProvider(webauthnSvc, userSvc), ac, tokenVerifier))

	logger.Infof("[Auth] Registry 初始化完成: %v", registry.Summary())
	return registry
}

// initCaptchaVerifier 初始化 Captcha 验证器
func initCaptchaVerifier() (captcha.Verifier, error) {
	cfg := config.Cfg()

	siteKey := cfg.GetString("vchan.captcha.turnstile.app_id")
	secretKey := cfg.GetString("vchan.captcha.turnstile.secret")
	if siteKey == "" || secretKey == "" {
		return nil, fmt.Errorf("vchan.captcha.turnstile.app_id or vchan.captcha.turnstile.secret is not set")
	}
	return captcha.NewTurnstileVerifier(siteKey, secretKey), nil
}

// initMailSender 初始化直接 SMTP 邮件发送器。
// 当启用 eventing（配置了 [eventing] endpoint）时返回 nil，验证码投递由 Challenge 领域事件驱动完成。
func initMailSender() (factor.EmailSender, error) {
	if config.GetEventingConfig().Enabled() {
		logger.Info("[Auth] 已启用事件驱动验证码投递，跳过本地 SMTP 发送器初始化")
		return nil, nil
	}

	cfg := config.GetMailConfig()

	sender, err := mail.NewSender(&mail.SenderConfig{
		Host:     cfg.Host,
		Port:     cfg.Port,
		Username: cfg.Username,
		Password: cfg.Password,
		UseSSL:   cfg.UseSSL,
	})
	if err != nil {
		return nil, fmt.Errorf("创建邮件发送器失败: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if verifyOptionalDependency(ctx, "[Auth] 邮件发送器", sender.Verify) {
		logger.Infof("[Auth] 邮件连接池初始化成功: %s:%d", cfg.Host, cfg.Port)
	}
	return internalmail.NewSMTPAdapter(sender), nil
}

// initEventPublisher 初始化领域事件发布器（未配置 eventing.endpoint 时使用空实现）
func initEventPublisher(pool *async.Pool, tokenIssuer tokenIssuer) (events.Publisher, error) {
	cfg := config.GetEventingConfig()
	audience := config.GetEventingAudience()
	clientID := config.GetEventingClientID()
	source := clientID
	if cfg.Source != "" {
		source = cfg.Source
	}
	opts := []commoneventing.Option{
		commoneventing.WithPool(pool),
		commoneventing.WithErrorHandler(func(ev commoneventing.Event, pubErr error) {
			logger.Warnf("[Events] 发布领域事件失败: type=%s subject=%s err=%v", ev.Type(), ev.Subject(), pubErr)
		}),
	}
	if tokenIssuer != nil {
		opts = append(opts, commoneventing.WithTokenProvider(func(ctx context.Context) (string, error) {
			return tokenIssuer.IssueServiceAccessToken(ctx, clientID, audience, "", 2*time.Minute)
		}))
	}
	bus, err := commoneventing.NewFromConfig(config.Cfg(), source, opts...)
	if err != nil {
		return nil, fmt.Errorf("创建领域事件发布器失败: %w", err)
	}
	sealers := make(map[string]asymmetric.Sealer)
	for chType, spec := range config.GetEventingSealKeys() {
		sealer, sealErr := asymmetric.NewHPKESealerFromSpec(hpke.DHKEM(ecdh.X25519()), spec)
		if sealErr != nil {
			return nil, fmt.Errorf("初始化 %s 事件密封公钥失败: %w", chType, sealErr)
		}
		sealers[chType] = sealer
	}
	if cfg.Enabled() {
		logger.Infof("[Auth] 领域事件发布器初始化完成: %s (source=%s audience=%s client_id=%s sealers=%d)", cfg.Endpoint, source, audience, clientID, len(sealers))
	}
	return events.NewChallengePublisher(bus, source, sealers), nil
}

type tokenIssuer interface {
	IssueServiceAccessToken(ctx context.Context, clientID, audience, scope string, expiresIn time.Duration) (string, error)
}

func verifyOptionalDependency(ctx context.Context, name string, verify func(context.Context) error) bool {
	if err := verify(ctx); err != nil {
		logger.Warnf("%s 预检失败，相关能力将保持降级: %v", name, err)
		return false
	}
	return true
}
