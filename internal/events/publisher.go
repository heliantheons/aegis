package events

import (
	"context"
	"strings"
	"time"

	"github.com/heliantheons/aegis/internal/types"
	commoneventing "github.com/heliantheons/common/eventing"
	"github.com/heliantheons/common/logger"
)

const (
	// DefaultSource Aegis Challenge 领域事件默认 Source URN
	DefaultSource = "urn:heliantheon:aegis:challenge"

	// EventTypeChallengeInitiated 用户发起 Challenge 事件
	EventTypeChallengeInitiated = "com.heliantheon.aegis.challenge.initiated.v1"
	// EventTypeChallengeVerified Challenge 主验证通过事件
	EventTypeChallengeVerified = "com.heliantheon.aegis.challenge.verified.v1"
	// EventTypeChallengeFailed Challenge 主验证失败事件
	EventTypeChallengeFailed = "com.heliantheon.aegis.challenge.failed.v1"
)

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

// NoopPublisher 空实现（未配置事件入口时使用）
type NoopPublisher struct{}

// NewNoopPublisher 创建空事件发布器
func NewNoopPublisher() *NoopPublisher {
	return &NoopPublisher{}
}

func (*NoopPublisher) PublishChallengeInitiated(context.Context, *types.Challenge, string) {}
func (*NoopPublisher) PublishChallengeVerified(context.Context, *types.Challenge, string)  {}
func (*NoopPublisher) PublishChallengeFailed(context.Context, *types.Challenge, string, string) {
}

// ChallengePublisher 基于 common/eventing.Publisher 的 Challenge 领域事件发布器
type ChallengePublisher struct {
	bus commoneventing.Publisher
}

// NewChallengePublisher 创建 Challenge 领域事件发布器（传入 nil 时退回空实现）
func NewChallengePublisher(bus commoneventing.Publisher) *ChallengePublisher {
	if bus == nil {
		bus = commoneventing.NewNoopPublisher()
	}
	return &ChallengePublisher{bus: bus}
}

// PublishChallengeInitiated 异步发布 Challenge 发起事件
func (p *ChallengePublisher) PublishChallengeInitiated(ctx context.Context, ch *types.Challenge, ip string) {
	p.publish(ctx, EventTypeChallengeInitiated, ch, ip, "")
}

// PublishChallengeVerified 异步发布 Challenge 验证通过事件
func (p *ChallengePublisher) PublishChallengeVerified(ctx context.Context, ch *types.Challenge, ip string) {
	p.publish(ctx, EventTypeChallengeVerified, ch, ip, "")
}

// PublishChallengeFailed 异步发布 Challenge 验证失败事件
func (p *ChallengePublisher) PublishChallengeFailed(ctx context.Context, ch *types.Challenge, ip string, reason string) {
	p.publish(ctx, EventTypeChallengeFailed, ch, ip, reason)
}

func (p *ChallengePublisher) publish(ctx context.Context, eventType string, ch *types.Challenge, ip string, reason string) {
	if ch == nil {
		return
	}
	resolvedIP := strings.TrimSpace(ip)
	if resolvedIP == "" {
		resolvedIP = strings.TrimSpace(ch.IP)
	}
	now := time.Now().UTC()
	ev, err := commoneventing.NewEvent(eventType, ch.ID, ChallengeEventData{
		ChallengeID: ch.ID,
		ClientID:    ch.ClientID,
		Audience:    ch.Audience,
		Type:        ch.Type,
		ChannelType: string(ch.ChannelType),
		Channel:     strings.TrimSpace(ch.Channel),
		IP:          resolvedIP,
		Reason:      strings.TrimSpace(reason),
		OccurredAt:  now,
	})
	if err != nil {
		logger.Warnf("[Events] 构造领域事件失败: type=%s subject=%s err=%v", eventType, ch.ID, err)
		return
	}
	p.bus.PublishAsync(ctx, ev)
}
