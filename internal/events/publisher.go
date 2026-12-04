package events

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

	"github.com/heliantheon/aegis/internal/types"
	"github.com/heliantheon/common/async"
	"github.com/heliantheon/common/logger"
)

const (
	// CloudEvents 1.0 结构化内容类型
	cloudEventsContentType = "application/cloudevents+json"
	defaultEventSource     = "urn:heliantheon:aegis:challenge"
	defaultPublishTimeout  = 3 * time.Second

	// EventTypeChallengeInitiated 用户发起 Challenge 事件
	EventTypeChallengeInitiated = "com.heliantheon.aegis.challenge.initiated.v1"
	// EventTypeChallengeVerified Challenge 主验证通过事件
	EventTypeChallengeVerified = "com.heliantheon.aegis.challenge.verified.v1"
	// EventTypeChallengeFailed Challenge 主验证失败事件
	EventTypeChallengeFailed = "com.heliantheon.aegis.challenge.failed.v1"
)

// CloudEvent 标准 CloudEvents v1.0 结构化载荷
type CloudEvent struct {
	SpecVersion     string `json:"specversion"`
	Type            string `json:"type"`
	Source          string `json:"source"`
	ID              string `json:"id"`
	Subject         string `json:"subject,omitempty"`
	Time            string `json:"time"`
	DataContentType string `json:"datacontenttype"`
	Data            any    `json:"data"`
}

// ChallengeEventData Challenge 领域事件载荷（保留原始业务标识供内部审计/风控消费，严禁包含验证码明文或原始凭证）
type ChallengeEventData struct {
	ChallengeID string    `json:"challenge_id"`
	ClientID    string    `json:"client_id"`
	Audience    string    `json:"audience"`
	Type        string    `json:"type,omitempty"`
	ChannelType string    `json:"channel_type"`
	Channel     string    `json:"channel,omitempty"`
	IP          string    `json:"ip,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// Publisher Aegis 领域事件发布接口
type Publisher interface {
	PublishChallengeInitiated(ctx context.Context, ch *types.Challenge, ip string)
	PublishChallengeVerified(ctx context.Context, ch *types.Challenge, ip string)
	PublishChallengeFailed(ctx context.Context, ch *types.Challenge, ip string, reason string)
}

// NoopPublisher 空实现（未配置 Knative Broker 时使用）
type NoopPublisher struct{}

// NewNoopPublisher 创建空事件发布器
func NewNoopPublisher() *NoopPublisher {
	return &NoopPublisher{}
}

func (*NoopPublisher) PublishChallengeInitiated(context.Context, *types.Challenge, string) {}
func (*NoopPublisher) PublishChallengeVerified(context.Context, *types.Challenge, string)  {}
func (*NoopPublisher) PublishChallengeFailed(context.Context, *types.Challenge, string, string) {
}

// BrokerPublisherConfig Knative Broker 发布器配置
type BrokerPublisherConfig struct {
	BrokerURL  string
	Source     string
	Timeout    time.Duration
	Pool       *async.Pool
	HTTPClient *http.Client
}

// BrokerPublisher 向 Knative Eventing Broker 异步发布 CloudEvents v1.0 领域事件
type BrokerPublisher struct {
	brokerURL  string
	source     string
	timeout    time.Duration
	pool       *async.Pool
	httpClient *http.Client
}

// NewBrokerPublisher 创建 Knative Broker 领域事件发布器
func NewBrokerPublisher(cfg BrokerPublisherConfig) (*BrokerPublisher, error) {
	brokerURL := strings.TrimSpace(cfg.BrokerURL)
	if brokerURL == "" {
		return nil, errors.New("eventing broker url is required")
	}
	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		source = defaultEventSource
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultPublishTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are not allowed for eventing broker requests")
			},
		}
	}
	return &BrokerPublisher{
		brokerURL:  brokerURL,
		source:     source,
		timeout:    timeout,
		pool:       cfg.Pool,
		httpClient: client,
	}, nil
}

// PublishChallengeInitiated 异步发布 Challenge 发起事件
func (p *BrokerPublisher) PublishChallengeInitiated(ctx context.Context, ch *types.Challenge, ip string) {
	p.publishAsync(ctx, EventTypeChallengeInitiated, ch, ip, "")
}

// PublishChallengeVerified 异步发布 Challenge 验证通过事件
func (p *BrokerPublisher) PublishChallengeVerified(ctx context.Context, ch *types.Challenge, ip string) {
	p.publishAsync(ctx, EventTypeChallengeVerified, ch, ip, "")
}

// PublishChallengeFailed 异步发布 Challenge 验证失败事件
func (p *BrokerPublisher) PublishChallengeFailed(ctx context.Context, ch *types.Challenge, ip string, reason string) {
	p.publishAsync(ctx, EventTypeChallengeFailed, ch, ip, reason)
}

func (p *BrokerPublisher) publishAsync(ctx context.Context, eventType string, ch *types.Challenge, ip string, reason string) {
	if ch == nil {
		return
	}
	event := p.buildChallengeEvent(eventType, ch, ip, reason)
	baseCtx := context.WithoutCancel(ctx)
	run := func() {
		pubCtx, cancel := context.WithTimeout(baseCtx, p.timeout)
		defer cancel()
		if err := p.post(pubCtx, event); err != nil {
			logger.Warnf("[Events] 发布领域事件失败: type=%s subject=%s err=%v", event.Type, event.Subject, err)
		}
	}
	if p.pool != nil {
		p.pool.Go(run)
		return
	}
	go run()
}

func (p *BrokerPublisher) buildChallengeEvent(eventType string, ch *types.Challenge, ip string, reason string) CloudEvent {
	now := time.Now().UTC()
	resolvedIP := strings.TrimSpace(ip)
	if resolvedIP == "" {
		resolvedIP = strings.TrimSpace(ch.IP)
	}
	return CloudEvent{
		SpecVersion:     "1.0",
		Type:            eventType,
		Source:          p.source,
		ID:              uuid.NewString(),
		Subject:         ch.ID,
		Time:            now.Format(time.RFC3339Nano),
		DataContentType: "application/json",
		Data: ChallengeEventData{
			ChallengeID: ch.ID,
			ClientID:    ch.ClientID,
			Audience:    ch.Audience,
			Type:        ch.Type,
			ChannelType: string(ch.ChannelType),
			Channel:     strings.TrimSpace(ch.Channel),
			IP:          resolvedIP,
			Reason:      strings.TrimSpace(reason),
			OccurredAt:  now,
		},
	}
}

func (p *BrokerPublisher) post(ctx context.Context, event CloudEvent) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal cloud event: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.brokerURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build broker request: %w", err)
	}
	req.Header.Set("Content-Type", cloudEventsContentType)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post cloud event: %w", err)
	}
	defer func() {
		if _, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); drainErr != nil {
			logger.Debugf("[Events] 清空响应体失败: %v", drainErr)
		}
		resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("eventing broker returned status %d", resp.StatusCode)
	}
	return nil
}
