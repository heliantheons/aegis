package factor

import (
	"context"
	"fmt"

	"github.com/heliantheons/aegis/internal/authenticator/webauthn"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/internal/user"
)

// WebAuthnProvider WebAuthn 认证因子 Provider
// 用于验证场景（区别于 Passkey IDP 的无密码登录场景）
type WebAuthnProvider struct {
	webauthnSvc *webauthn.Service
	users       *user.Service
}

// NewWebAuthnProvider 创建 WebAuthn 认证因子 Provider
func NewWebAuthnProvider(webauthnSvc *webauthn.Service, users *user.Service) *WebAuthnProvider {
	return &WebAuthnProvider{
		webauthnSvc: webauthnSvc,
		users:       users,
	}
}

// Type 返回因子类型标识
func (*WebAuthnProvider) Type() string {
	return TypeWebAuthn
}

func (p *WebAuthnProvider) Initiate(ctx context.Context, challenge *types.Challenge) error {
	if challenge == nil {
		return fmt.Errorf("challenge is required")
	}

	if challenge.Channel == "" {
		return fmt.Errorf("channel is required for webauthn factor")
	}

	u, err := p.users.ResolveByPrincipal(ctx, challenge.Channel)
	if err != nil {
		return fmt.Errorf("resolve webauthn user: %w", err)
	}
	// 规范化为实际认证通过用户的 OpenID，避免将前端传入的任意 principal 直接写入 ChallengeToken.sub。
	challenge.Channel = u.OpenID

	existingCredentials, err := p.webauthnSvc.ListCredentials(ctx, u.OpenID)
	if err != nil {
		return fmt.Errorf("list webauthn credentials: %w", err)
	}

	options, err := p.webauthnSvc.InitializeAuthentication(ctx, challenge.ID, u, existingCredentials, challenge.ExpiresIn())
	if err != nil {
		return err
	}
	challenge.SetData(types.ChallengeDataOptions, options)
	return nil
}

// Verify 验证 WebAuthn 凭证
// proof: WebAuthn assertion JSON（前端 navigator.credentials.get() 序列化结果）
func (p *WebAuthnProvider) Verify(ctx context.Context, challenge *types.Challenge, proof string) (bool, error) {
	if proof == "" {
		return false, fmt.Errorf("webauthn assertion is required")
	}

	if challenge == nil || challenge.ID == "" {
		return false, fmt.Errorf("challenge_id is required")
	}

	if _, err := p.webauthnSvc.CompleteAuthentication(ctx, challenge.ID, []byte(proof)); err != nil {
		return false, fmt.Errorf("webauthn verification failed: %w", err)
	}

	return true, nil
}

// Prepare 准备前端公开配置
func (p *WebAuthnProvider) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{
		Connection: TypeWebAuthn,
		Identifier: p.webauthnSvc.GetRPID(),
	}
}
