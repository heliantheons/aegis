// Package passkey provides Passkey (WebAuthn) passwordless login as an IDP.
package passkey

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authenticator/webauthn"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/logger"
)

const (
	// TypePasskey Passkey IDP 类型标识
	TypePasskey = "passkey"

	flowCeremonyPrefix = "flow:"
)

type ceremonyService interface {
	GetRPID() string
	InitializeDiscoverableAuthenticationCeremony(ctx context.Context, ceremonyID string, ttl time.Duration) (*protocol.CredentialAssertion, error)
	VerifyAuthentication(ctx context.Context, ceremonyID string, assertionBody []byte) (string, *gowebauthn.Credential, error)
	PatchCredentialSignCount(ctx context.Context, credentialID string, signCount uint32) error
}

// Provider Passkey 身份提供者
// 用于无密码登录场景（Discoverable Credentials）
type Provider struct {
	webauthnSvc ceremonyService
}

// NewProvider 创建 Passkey Provider
func NewProvider(webauthnSvc *webauthn.Service) *Provider {
	p := &Provider{}
	if webauthnSvc != nil {
		p.webauthnSvc = webauthnSvc
	}
	return p
}

// Type 返回 IDP 类型
func (*Provider) Type() string {
	return TypePasskey
}

// Login 执行 Passkey 登录。
// proof: WebAuthn assertion JSON
// 通过 IDPAuthenticator 注入的 LoginContext.FlowID 定位当前 AuthFlow 绑定的 ceremony。
func (p *Provider) Login(ctx context.Context, proof string, params ...any) (*models.TUserInfo, error) {
	login := idp.LoginContextFromParams(params)
	if login.FlowID == "" {
		return nil, errors.New("auth flow id is required")
	}
	return p.verify(ctx, login.FlowID, proof)
}

// Initiate 按当前 AuthFlow 单槽覆写初始化 Passkey discoverable ceremony。
func (p *Provider) Initiate(ctx context.Context, initiation *idp.InitiateContext, _ string) (*idp.InitiateResponse, error) {
	if initiation == nil || initiation.Flow == nil || initiation.Flow.ID == "" {
		return nil, errors.New("passkey initiation context is incomplete")
	}
	options, err := p.webauthnSvc.InitializeDiscoverableAuthenticationCeremony(
		ctx,
		flowCeremonyID(initiation.Flow.ID),
		webauthn.DefaultWebAuthnCeremonyTTL,
	)
	if err != nil {
		return nil, err
	}
	return &idp.InitiateResponse{
		Options: options,
	}, nil
}

// Resolve Passkey 不支持通过 principal 本地查找
func (*Provider) Resolve(_ context.Context, _ string) (*models.TUserInfo, error) {
	return nil, errors.New("passkey provider does not support resolve")
}

// FetchAdditionalInfo Passkey 不支持获取额外信息
func (*Provider) FetchAdditionalInfo(_ context.Context, infoType string, _ ...any) (*idp.AdditionalInfo, error) {
	return nil, fmt.Errorf("passkey does not support fetching %s", infoType)
}

// Prepare 准备前端配置
func (p *Provider) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{
		Connection: TypePasskey,
		Identifier: p.webauthnSvc.GetRPID(),
	}
}

func (p *Provider) verify(ctx context.Context, flowID, proof string) (*models.TUserInfo, error) {
	if flowID == "" {
		return nil, errors.New("auth flow id is required")
	}
	if proof == "" {
		return nil, errors.New("webauthn assertion is required")
	}

	userID, credential, err := p.webauthnSvc.VerifyAuthentication(ctx, flowCeremonyID(flowID), []byte(proof))
	if err != nil {
		logger.Errorf("[Passkey] VerifyAuthentication failed: %v", err)
		return nil, fmt.Errorf("passkey authentication failed: %w", err)
	}

	if credential != nil {
		credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
		if err := p.webauthnSvc.PatchCredentialSignCount(ctx, credentialID, credential.Authenticator.SignCount); err != nil {
			logger.Warnf("[Passkey] PatchCredentialSignCount failed: %v", err)
		}
	}

	return &models.TUserInfo{
		TOpenID: userID,
		RawData: fmt.Sprintf(`{"user_id":"%s","type":"passkey"}`, userID),
	}, nil
}

func flowCeremonyID(flowID string) string {
	return flowCeremonyPrefix + flowID
}
