// Package password provides the shared RFC 9807 OPAQUE password login IDP used by user and staff connections.
package password

import (
	"context"
	"errors"
	"fmt"
	"strings"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/logger"
)

var _ idp.Provider = (*Provider)(nil)

type handshake interface {
	BeginLogin(ctx context.Context, flowID, connection, principal, ke1B64 string, subject *opaque.LoginSubject) (ke2B64 string, err error)
	FinishLogin(ctx context.Context, flowID, connection, principal, ke3B64 string) (*models.TUserInfo, error)
}

type loginProber interface {
	ProbeLoginInit(ctx context.Context, flow *types.AuthFlow, principal string) (aegisac.Decision, error)
}

type initiateParams struct {
	Principal string `json:"principal"`
	KE1       string `json:"ke1"`
}

// Provider 实现基于 RFC 9807 OPAQUE 的账号密码登录 IDP（供 user / staff 复用）。
type Provider struct {
	idpType   string
	hermes    *hermes.Client
	handshake handshake
	ac        loginProber
}

// NewProvider 创建指定连接类型的 OPAQUE 密码认证 Provider。
func NewProvider(idpType string, hermesClient *hermes.Client, opaqueSvc *opaque.Service, ac *aegisac.Manager) *Provider {
	p := &Provider{
		idpType:   idpType,
		hermes:    hermesClient,
		handshake: opaqueSvc,
	}
	if ac != nil {
		p.ac = ac
	}
	return p
}

// Type 返回 IDP 类型标识。
func (p *Provider) Type() string {
	return p.idpType
}

// Initiate 执行 OPAQUE 登录第一步（KE1 → KE2）。
func (p *Provider) Initiate(ctx context.Context, initiation *idp.InitiateContext, strategy string) (*idp.InitiateResponse, error) {
	if err := p.validateInitiateContext(initiation, strategy); err != nil {
		return nil, err
	}
	params, err := parseInitiateParams(initiation)
	if err != nil {
		return nil, err
	}
	if err := p.probeLogin(ctx, initiation.Flow, params.Principal); err != nil {
		return nil, err
	}

	subject, err := p.lookupLoginSubject(ctx, params.Principal)
	if err != nil {
		return nil, err
	}
	ke2, err := p.handshake.BeginLogin(ctx, initiation.Flow.ID, p.idpType, params.Principal, params.KE1, subject)
	if err != nil {
		if errors.Is(err, opaque.ErrInvalidMessage) {
			return nil, autherrors.NewInvalidRequest("invalid opaque login request")
		}
		return nil, fmt.Errorf("opaque login initiate: %w", err)
	}

	logger.Infof("[%s] OPAQUE 登录初始化完成 - Identifier: %s", p.idpType, maskIdentifier(params.Principal))
	return &idp.InitiateResponse{
		Options: map[string]any{
			"ke2": ke2,
		},
	}, nil
}

// Login 执行 OPAQUE 登录第二步（验证 KE3）。
func (p *Provider) Login(ctx context.Context, proof string, params ...any) (*models.TUserInfo, error) {
	login := idp.LoginContextFromParams(params)
	if login.Strategy != types.StrategyPassword {
		return nil, autherrors.NewInvalidRequest("password strategy is required")
	}
	userInfo, err := p.handshake.FinishLogin(
		ctx,
		login.FlowID,
		p.idpType,
		idp.NormalizePasswordPrincipal(login.Principal),
		proof,
	)
	if err != nil {
		if errors.Is(err, opaque.ErrInvalidCredentials) || errors.Is(err, opaque.ErrSessionNotFound) {
			return nil, autherrors.NewInvalidCredentials("authentication failed")
		}
		return nil, err
	}
	return userInfo, nil
}

// Resolve 通过 principal 查找用户信息（不验证凭证，用于 delegate 路径）。
func (p *Provider) Resolve(ctx context.Context, principal string) (*models.TUserInfo, error) {
	user, identity, err := idp.ResolveUserIdentity(ctx, p.hermes, p.idpType, principal)
	if err != nil {
		return nil, err
	}
	return &models.TUserInfo{
		TOpenID:  identity.TOpenID,
		Nickname: stringValue(user.Nickname),
		Email:    stringValue(user.Email),
		Picture:  stringValue(user.Picture),
	}, nil
}

// FetchAdditionalInfo 补充获取用户信息。
func (p *Provider) FetchAdditionalInfo(_ context.Context, infoType string, _ ...any) (*idp.AdditionalInfo, error) {
	return nil, errors.New(p.idpType + " provider does not support fetching " + infoType)
}

// Prepare 准备前端所需的公开配置。
func (p *Provider) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{
		Connection: p.idpType,
	}
}

func (p *Provider) validateInitiateContext(initiation *idp.InitiateContext, strategy string) error {
	if initiation == nil || initiation.Flow == nil {
		return errs.Internal(errors.New("password initiation context is incomplete"))
	}
	if p.ac == nil {
		return errs.Internal(errors.New("password access control is not configured"))
	}
	if strategy != types.StrategyPassword {
		return autherrors.NewInvalidRequest("password strategy is required")
	}
	if cfg := initiation.Flow.ConnectionMap[p.idpType]; cfg != nil && len(cfg.Strategy) > 0 && !cfg.ContainsStrategy(types.StrategyPassword) {
		return autherrors.NewInvalidRequestf("password strategy is not enabled for connection %s", p.idpType)
	}
	return nil
}

func (p *Provider) probeLogin(ctx context.Context, flow *types.AuthFlow, principal string) error {
	decision, err := p.ac.ProbeLoginInit(ctx, flow, principal)
	if err != nil {
		return err
	}
	if decision.Has(aegisac.RateLimited) {
		return autherrors.NewTooManyRequests(decision.RetryAfter)
	}
	if decision.Has(aegisac.Captcha) {
		aegisac.RequireCaptchaOnFlow(flow)
		return aegisac.ErrCaptchaRequired
	}
	return nil
}

func (p *Provider) lookupLoginSubject(ctx context.Context, principal string) (*opaque.LoginSubject, error) {
	user, identity, err := idp.ResolveUserIdentity(ctx, p.hermes, p.idpType, principal)
	if err != nil {
		if errs.IsKind(err, errs.KindNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &opaque.LoginSubject{
		OpenID:   user.OpenID,
		TOpenID:  identity.TOpenID,
		Nickname: stringValue(user.Nickname),
		Email:    stringValue(user.Email),
		Picture:  stringValue(user.Picture),
		Active:   user.IsActive(),
	}, nil
}

func parseInitiateParams(initiation *idp.InitiateContext) (*initiateParams, error) {
	var params initiateParams
	if err := initiation.DecodeParams(&params); err != nil {
		return nil, autherrors.NewInvalidRequest("invalid initiate params")
	}
	params.Principal = idp.NormalizePasswordPrincipal(params.Principal)
	params.KE1 = strings.TrimSpace(params.KE1)
	if params.Principal == "" || params.KE1 == "" {
		return nil, autherrors.NewInvalidRequest("params.principal and params.ke1 are required")
	}
	return &params, nil
}

func stringValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func maskIdentifier(identifier string) string {
	if len(identifier) <= 4 {
		return "***"
	}
	return identifier[:2] + "***" + identifier[len(identifier)-2:]
}
