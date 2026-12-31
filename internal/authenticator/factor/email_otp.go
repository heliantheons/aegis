package factor

import (
	"context"
	"time"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/logger"
)

var _ Provider = (*EmailOTPProvider)(nil)

// SendCodeRequest 验证码邮件发送请求
type SendCodeRequest struct {
	ChallengeID string
	Email       string
	Code        string
	Scene       string
	ExpiresAt   time.Time
}

// EmailSender 邮件发送接口
// Scene 由业务层根据 challenge.Type 映射，Sender 实现按 Scene 选择模板渲染或委托 Chaos 异步投递
type EmailSender interface {
	SendCode(ctx context.Context, req SendCodeRequest) error
}

// EmailOTPProvider 邮件验证码认证因子 Provider
type EmailOTPProvider struct {
	emailSender EmailSender
	cache       *cache.Manager
}

// NewEmailOTPProvider 创建邮件验证码认证因子 Provider
func NewEmailOTPProvider(emailSender EmailSender, cache *cache.Manager) *EmailOTPProvider {
	return &EmailOTPProvider{
		emailSender: emailSender,
		cache:       cache,
	}
}

// Type 返回因子类型标识
func (*EmailOTPProvider) Type() string {
	return TypeEmailOTP
}

func (p *EmailOTPProvider) Initiate(ctx context.Context, challenge *types.Challenge) error {
	email, ok := user.ParseEmail(challenge.Channel)
	if !ok {
		return autherrors.NewInvalidRequestf("invalid email format: %s", challenge.Channel)
	}
	challenge.Channel = email
	return p.sendOTP(ctx, challenge)
}

// Verify 验证邮件验证码
// proof: OTP 验证码
func (p *EmailOTPProvider) Verify(ctx context.Context, challenge *types.Challenge, proof string) error {
	if proof == "" || challenge == nil || challenge.ID == "" {
		return authenticator.ErrVerificationFailed
	}

	otpKey := types.CacheKeyPrefixEmailOTP + challenge.ID
	storedCode, err := p.cache.GetOTP(ctx, otpKey)
	if err != nil {
		return authenticator.ErrVerificationFailed
	}

	if storedCode != proof {
		return authenticator.ErrVerificationFailed
	}

	// 验证成功，删除 OTP
	if err := p.cache.DeleteOTP(ctx, otpKey); err != nil {
		logger.Warnf("[EmailOTP] 删除 OTP 失败: %v", err)
	}

	return nil
}

// Prepare 准备前端公开配置
func (*EmailOTPProvider) Prepare() *types.ConnectionConfig {
	return &types.ConnectionConfig{
		Connection: TypeEmailOTP,
	}
}

// ==================== 内部方法 ====================

// sendOTP 发送邮件验证码
func (p *EmailOTPProvider) sendOTP(ctx context.Context, ch *types.Challenge) error {
	code, err := helpers.GenerateOTP(6)
	if err != nil {
		return err
	}

	otpKey := types.CacheKeyPrefixEmailOTP + ch.ID
	if err := p.cache.SaveOTP(ctx, otpKey, code); err != nil {
		return err
	}

	scene := otpScene(ch.Type)
	if p.emailSender != nil {
		if err := p.emailSender.SendCode(ctx, SendCodeRequest{
			ChallengeID: ch.ID,
			Email:       ch.Channel,
			Code:        code,
			Scene:       scene,
			ExpiresAt:   ch.ExpiresAt,
		}); err != nil {
			logger.Errorf("[EmailOTP] 发送邮件失败: %v", err)
			return err
		}
	} else {
		// 事件驱动投递模式：由外层 ChallengePublisher 密封 DeliveryData 并同步发布至 Keryx。
		ch.DeliveryData = map[string]any{
			"code":  code,
			"scene": scene,
		}
	}
	logger.Infof("[EmailOTP] 已发送验证码 - Email: %s", helpers.MaskEmail(ch.Channel))
	return nil
}

// otpScene 将业务类型映射到邮件模板场景
func otpScene(typ string) string {
	switch typ {
	case "register":
		return "otp_register"
	case "staff:reset", "user:reset":
		return "otp_reset_password"
	case "staff:email", "user:email":
		return "otp_bind_email"
	case "mfa:verify":
		return "otp_mfa"
	case "verify_identity":
		return "otp_verify_identity"
	case "delete_account":
		return "otp_delete_account"
	default:
		return "otp_login"
	}
}
