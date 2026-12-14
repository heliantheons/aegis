// Package password provides the shared RFC 9807 OPAQUE password login IDP used by user and staff connections.
package password

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/logger"
)

var (
	_ idp.Provider  = (*Provider)(nil)
	_ idp.Initiator = (*Provider)(nil)
)

type handshake interface {
	BeginLogin(ctx context.Context, flowID, connection, principal, ke1B64 string, subject *opaque.LoginSubject) (ke2B64 string, err error)
	FinishLogin(ctx context.Context, flowID, connection, principal, ke3B64 string) (*models.TUserInfo, error)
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
}

// NewProvider 创建指定连接类型的 OPAQUE 密码认证 Provider。
func NewProvider(idpType string, hermesClient *hermes.Client, opaqueSvc *opaque.Service) *Provider {
	return &Provider{
		idpType:   idpType,
		hermes:    hermesClient,
		handshake: opaqueSvc,
	}
}

// Type 返回 IDP 类型标识。
func (p *Provider) Type() string {
	return p.idpType
}

// Initiate 执行 OPAQUE 登录第一步（KE1 → KE2）。
func (p *Provider) Initiate(ctx context.Context, flow *types.AuthFlow, rawParams jsontext.Value) (*idp.InitiateResponse, error) {
	if err := p.validateInitiate(flow); err != nil {
		return nil, err
	}
	params, err := parseInitiateParams(rawParams)
	if err != nil {
		return nil, err
	}

	subject, err := p.lookupLoginSubject(ctx, params.Principal)
	if err != nil {
		return nil, err
	}
	ke2, err := p.handshake.BeginLogin(ctx, flow.ID, p.idpType, params.Principal, params.KE1, subject)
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
// flow: 当前 AuthFlow（用 flow.ID 定位握手会话）
// proof: OPAQUE KE3 base64
// params[0]: principal（用户名/邮箱/手机号）
// params[1]: strategy（必须为 password）
func (p *Provider) Login(ctx context.Context, flow *types.AuthFlow, proof string, params ...any) (*models.TUserInfo, error) {
	if idp.LoginStrategy(params...) != types.StrategyPassword {
		return nil, autherrors.NewInvalidRequest("password strategy is required")
	}
	principal, _ := idp.LoginPrincipal(params...)
	userInfo, err := p.handshake.FinishLogin(
		ctx,
		flow.ID,
		p.idpType,
		idp.NormalizePasswordPrincipal(principal),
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

func (p *Provider) validateInitiate(flow *types.AuthFlow) error {
	if flow.GetExtra(types.ExtraKeyStrategy) != types.StrategyPassword {
		return autherrors.NewInvalidRequest("password strategy is required")
	}
	if cfg := flow.ConnectionMap[p.idpType]; cfg != nil && len(cfg.Strategy) > 0 && !cfg.ContainsStrategy(types.StrategyPassword) {
		return autherrors.NewInvalidRequestf("password strategy is not enabled for connection %s", p.idpType)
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

func parseInitiateParams(rawParams jsontext.Value) (*initiateParams, error) {
	if len(rawParams) == 0 {
		return nil, autherrors.NewInvalidRequest("invalid initiate params")
	}
	var params initiateParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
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
