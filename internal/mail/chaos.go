package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/internal/authenticator/factor"
	commonmail "github.com/heliantheons/common/mail"
)

const (
	defaultChaosAudience = "chaos"
	defaultChaosClientID = "chaos"
	defaultChaosTimeout  = 5 * time.Second
	serviceTokenTTL      = 2 * time.Minute
	mailSendScope        = "mail:send"
)

var (
	_ factor.EmailSender = (*ChaosSender)(nil)
	_ factor.EmailSender = (*SMTPAdapter)(nil)
)

// TokenIssuer 签发服务访问令牌（SAT）的最小接口
type TokenIssuer interface {
	GetIssuer() string
	Issue(ctx context.Context, t tokendef.Token) (string, error)
}

// ChaosSenderConfig Chaos 异步发信客户端配置
type ChaosSenderConfig struct {
	Endpoint    string
	Audience    string
	ClientID    string
	Timeout     time.Duration
	TokenIssuer TokenIssuer
	HTTPClient  *http.Client
}

// ChaosSender 通过 Chaos POST /api/mail 异步投递验证码邮件
type ChaosSender struct {
	endpoint    string
	audience    string
	clientID    string
	tokenIssuer TokenIssuer
	httpClient  *http.Client
}

// NewChaosSender 创建 Chaos 异步发信客户端
func NewChaosSender(cfg ChaosSenderConfig) (*ChaosSender, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, errors.New("chaos mail endpoint is required")
	}
	if cfg.TokenIssuer == nil {
		return nil, errors.New("token issuer is required for chaos mail sender")
	}
	audience := strings.TrimSpace(cfg.Audience)
	if audience == "" {
		audience = defaultChaosAudience
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		clientID = defaultChaosClientID
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultChaosTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are not allowed for chaos mail requests")
			},
		}
	}
	return &ChaosSender{
		endpoint:    endpoint,
		audience:    audience,
		clientID:    clientID,
		tokenIssuer: cfg.TokenIssuer,
		httpClient:  client,
	}, nil
}

type chaosSendMailRequest struct {
	To         string         `json:"to"`
	TemplateID string         `json:"template_id"`
	Variables  map[string]any `json:"variables"`
	ExpiresAt  *time.Time     `json:"expires_at,omitempty"`
}

// SendCode 将验证码发信意图同步提交给 Chaos（Chaos 入队 Knative Broker 后立即返回 202）
func (s *ChaosSender) SendCode(ctx context.Context, req factor.SendCodeRequest) error {
	sat := tokendef.NewClaimsBuilder().
		Issuer(s.tokenIssuer.GetIssuer()).
		ClientID(s.clientID).
		Audience(s.audience).
		ExpiresIn(serviceTokenTTL).
		Build(tokendef.NewServiceAccessTokenBuilder().Scope(mailSendScope))

	bearer, err := s.tokenIssuer.Issue(ctx, sat)
	if err != nil {
		return fmt.Errorf("issue chaos service token: %w", err)
	}

	payload := chaosSendMailRequest{
		To:         req.Email,
		TemplateID: req.Scene,
		Variables: map[string]any{
			"code": req.Code,
		},
	}
	if !req.ExpiresAt.IsZero() {
		exp := req.ExpiresAt.UTC()
		payload.ExpiresAt = &exp
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal chaos mail request: %w", err)
	}

	idempotencyKey := strings.TrimSpace(req.ChallengeID)
	if idempotencyKey == "" {
		idempotencyKey = uuid.NewString()
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint+"/api/mail", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build chaos mail request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+bearer)
	httpReq.Header.Set("Idempotency-Key", idempotencyKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("send chaos mail request: %w", err)
	}
	defer func() {
		resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK {
		if _, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); drainErr != nil {
			return fmt.Errorf("drain chaos mail response: %w", drainErr)
		}
		return nil
	}

	errSnippet, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
	if readErr != nil {
		return fmt.Errorf("chaos mail api returned status %d", resp.StatusCode)
	}
	return fmt.Errorf("chaos mail api returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(errSnippet)))
}

// SMTPAdapter 将 common/mail.Sender 适配为 factor.EmailSender（未启用 Chaos 时的回退实现）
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
