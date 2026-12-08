package mail

import (
	"context"

	"github.com/heliantheons/aegis/internal/authenticator/factor"
	commonmail "github.com/heliantheons/common/mail"
)

var _ factor.EmailSender = (*SMTPAdapter)(nil)

// SMTPAdapter 将 common/mail.Sender 适配为 factor.EmailSender（未启用事件驱动时的本地 SMTP 回退实现）。
type SMTPAdapter struct {
	sender *commonmail.Sender
}

// NewSMTPAdapter 创建 SMTP 适配器
func NewSMTPAdapter(sender *commonmail.Sender) *SMTPAdapter {
	return &SMTPAdapter{sender: sender}
}

// SendCode 通过直接 SMTP 发送验证码
func (a *SMTPAdapter) SendCode(ctx context.Context, req factor.SendCodeRequest) error {
	return a.sender.SendCode(ctx, req.Email, req.Code, req.Scene)
}
