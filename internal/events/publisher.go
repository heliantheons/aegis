package events

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/heliantheons/aegis/internal/types"
	cryptoutil "github.com/heliantheons/common/crypto"
	commoneventing "github.com/heliantheons/common/eventing"
	"github.com/heliantheons/common/logger"
)

const (
	// DefaultSource Aegis 发布事件的默认 Source（与 Keryx SAT client_id 一致）
	DefaultSource = "aegis"

	eventTypePrefix = "com.heliantheons.challenge"
)

// ChallengeEventData Challenge 领域事件载荷。
// 元数据保持明文供审计、风控与各渠道订阅方消费；涉及敏感投递数据（如 OTP 验证码）时，
// 通过 SealedPayload 使用接收方 X25519 公钥密封并绑定 CloudEvent 上下文 AAD。
type ChallengeEventData struct {
	ChallengeID   string                `json:"challenge_id"`
	ClientID      string                `json:"client_id"`
	Audience      string                `json:"audience"`
	Type          string                `json:"type,omitempty"`
	ChannelType   string                `json:"channel_type"`
	Channel       string                `json:"channel,omitempty"`
	IP            string                `json:"ip,omitempty"`
	Reason        string                `json:"reason,omitempty"`
	ExpiresAt     *time.Time            `json:"expires_at,omitempty"`
	OccurredAt    time.Time             `json:"occurred_at"`
	SealedPayload *cryptoutil.SealedBox `json:"sealed_payload,omitempty"`
}

// EventType 返回标准格式的 Challenge 事件类型：
// com.heliantheons.challenge.<channel_type>.<action>
func EventType(channelType types.ChannelType, action string) string {
	ch := strings.ToLower(strings.TrimSpace(string(channelType)))
	if ch == "" {
		ch = "unknown"
	}
	return eventTypePrefix + "." + ch + "." + strings.ToLower(strings.TrimSpace(action))
}

// Publisher Aegis 领域事件发布接口
type Publisher interface {
	PublishChallengeInitiated(ctx context.Context, ch *types.Challenge, ip string) error
	PublishChallengeVerified(ctx context.Context, ch *types.Challenge, ip string)
	PublishChallengeFailed(ctx context.Context, ch *types.Challenge, ip string, reason string)
}

// NoopPublisher 空实现（未配置事件入口时使用）
type NoopPublisher struct{}

// NewNoopPublisher 创建空事件发布器
func NewNoopPublisher() *NoopPublisher {
	return &NoopPublisher{}
}

func (*NoopPublisher) PublishChallengeInitiated(context.Context, *types.Challenge, string) error {
	return nil
}

func (*NoopPublisher) PublishChallengeVerified(context.Context, *types.Challenge, string) {}

func (*NoopPublisher) PublishChallengeFailed(context.Context, *types.Challenge, string, string) {}

// ChallengePublisher 基于 common/eventing.Publisher 的 Challenge 领域事件发布器。
// 当 Challenge 携带 DeliveryData 时，使用对应 channel_type 的 Sealer 加密并同步等待 Keryx 确认落盘。
type ChallengePublisher struct {
	bus     commoneventing.Publisher
	source  string
	sealers map[string]cryptoutil.Sealer
}

// NewChallengePublisher 创建 Challenge 领域事件发布器（传入 nil 时退回空实现）。
func NewChallengePublisher(bus commoneventing.Publisher, source string, sealers map[string]cryptoutil.Sealer) *ChallengePublisher {
	if bus == nil {
		bus = commoneventing.NewNoopPublisher()
	}
	trimmedSource := strings.TrimSpace(source)
	if trimmedSource == "" {
		trimmedSource = DefaultSource
	}
	copiedSealers := make(map[string]cryptoutil.Sealer, len(sealers))
	for k, v := range sealers {
		if v == nil {
			continue
		}
		if key := strings.ToLower(strings.TrimSpace(k)); key != "" {
			copiedSealers[key] = v
		}
	}
	return &ChallengePublisher{
		bus:     bus,
		source:  trimmedSource,
		sealers: copiedSealers,
	}
}

// PublishChallengeInitiated 发布 Challenge 发起事件。
// 当 Challenge 携带待投递敏感载荷（如 email-code 的 OTP）时，先密封载荷并同步等待 Keryx 202 落盘；
// 否则按普通领域事件异步发布。
func (p *ChallengePublisher) PublishChallengeInitiated(ctx context.Context, ch *types.Challenge, ip string) error {
	if ch == nil {
		return nil
	}
	hasDelivery := len(ch.DeliveryData) > 0
	ev, err := p.buildEvent(ctx, "initiated", ch, ip, "", hasDelivery)
	if err != nil {
		if hasDelivery {
			return err
		}
		logger.Warnf("[Events] 构造 Challenge initiated 事件失败: subject=%s err=%v", ch.ID, err)
		return nil
	}
	if hasDelivery {
		if err := p.bus.Publish(ctx, ev); err != nil {
			return fmt.Errorf("publish challenge initiated event: %w", err)
		}
		return nil
	}
	p.bus.PublishAsync(ctx, ev)
	return nil
}

// PublishChallengeVerified 异步发布 Challenge 验证通过事件
func (p *ChallengePublisher) PublishChallengeVerified(ctx context.Context, ch *types.Challenge, ip string) {
	p.publishAsync(ctx, "verified", ch, ip, "")
}

// PublishChallengeFailed 异步发布 Challenge 验证失败事件
func (p *ChallengePublisher) PublishChallengeFailed(ctx context.Context, ch *types.Challenge, ip string, reason string) {
	p.publishAsync(ctx, "failed", ch, ip, reason)
}

func (p *ChallengePublisher) publishAsync(ctx context.Context, action string, ch *types.Challenge, ip string, reason string) {
	if ch == nil {
		return
	}
	ev, err := p.buildEvent(ctx, action, ch, ip, reason, false)
	if err != nil {
		logger.Warnf("[Events] 构造领域事件失败: action=%s subject=%s err=%v", action, ch.ID, err)
		return
	}
	p.bus.PublishAsync(ctx, ev)
}

func (p *ChallengePublisher) buildEvent(ctx context.Context, action string, ch *types.Challenge, ip, reason string, includeDelivery bool) (commoneventing.Event, error) {
	resolvedIP := strings.TrimSpace(ip)
	if resolvedIP == "" {
		resolvedIP = strings.TrimSpace(ch.IP)
	}
	now := time.Now().UTC()
	eventType := EventType(ch.ChannelType, action)

	ev, err := commoneventing.NewEvent(eventType, ch.ID, nil)
	if err != nil {
		return commoneventing.Event{}, err
	}
	ev.SetSource(p.source)

	data := ChallengeEventData{
		ChallengeID: ch.ID,
		ClientID:    ch.ClientID,
		Audience:    ch.Audience,
		Type:        ch.Type,
		ChannelType: string(ch.ChannelType),
		Channel:     strings.TrimSpace(ch.Channel),
		IP:          resolvedIP,
		Reason:      strings.TrimSpace(reason),
		OccurredAt:  now,
	}
	if !ch.ExpiresAt.IsZero() {
		exp := ch.ExpiresAt.UTC()
		data.ExpiresAt = &exp
	}

	if includeDelivery {
		chType := strings.ToLower(strings.TrimSpace(string(ch.ChannelType)))
		sealer, ok := p.sealers[chType]
		if !ok {
			return commoneventing.Event{}, fmt.Errorf("missing sealer for channel_type %q", chType)
		}
		box, err := commoneventing.SealPayload(ctx, sealer, ev, ch.DeliveryData)
		if err != nil {
			return commoneventing.Event{}, err
		}
		data.SealedPayload = &box
	}

	if err := ev.SetData(commoneventing.ContentTypeJSON, data); err != nil {
		return commoneventing.Event{}, fmt.Errorf("set challenge event data: %w", err)
	}
	if ev.ID() == "" {
		return commoneventing.Event{}, errors.New("event id is empty")
	}
	return ev, nil
}
