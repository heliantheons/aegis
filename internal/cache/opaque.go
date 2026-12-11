package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-json-experiment/json"

	"github.com/heliantheons/aegis/config"
	pkgredis "github.com/heliantheons/common/redis"
)

const consumeOPAQUESessionScript = `
local value = redis.call("GET", KEYS[1])
if not value then
  return nil
end
redis.call("DEL", KEYS[1])
return value
`

// OPAQUERegistrationSession 绑定 OPAQUE 密码设置/重置两步流程的临时状态。
type OPAQUERegistrationSession struct {
	OpenID string `json:"openid"`
}

// OPAQUELoginSession 绑定 OPAQUE 登录两步流程的临时状态（KE2 → KE3）。
type OPAQUELoginSession struct {
	FlowID            string `json:"flow_id"`
	Connection        string `json:"connection"`
	Principal         string `json:"principal"`
	OpenID            string `json:"openid,omitempty"`
	TOpenID           string `json:"t_openid,omitempty"`
	Nickname          string `json:"nickname,omitempty"`
	Email             string `json:"email,omitempty"`
	Picture           string `json:"picture,omitempty"`
	CredentialID      string `json:"credential_id,omitempty"`
	ExpectedClientMAC []byte `json:"expected_client_mac"` // AEAD 密封的预期客户端 MAC，仅服务端可解封。
	Fake              bool   `json:"fake,omitempty"`
}

// SaveOPAQUERegistrationSession 保存短期 OPAQUE 注册会话（带 TTL）。
func (cm *Manager) SaveOPAQUERegistrationSession(ctx context.Context, uid string, session *OPAQUERegistrationSession, ttl time.Duration) error {
	if uid == "" || session == nil || session.OpenID == "" || ttl <= 0 {
		return errors.New("opaque registration session is invalid")
	}
	data, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("marshal opaque registration session: %w", err)
	}
	return cm.redis.Set(ctx, opaqueRegistrationKey(uid), string(data), ttl)
}

// ConsumeOPAQUERegistrationSession 原子读取并删除 OPAQUE 注册会话（防重放）。
func (cm *Manager) ConsumeOPAQUERegistrationSession(ctx context.Context, uid string) (*OPAQUERegistrationSession, error) {
	if uid == "" {
		return nil, ErrOPAQUESessionNotFound
	}
	encoded, err := cm.consumeOPAQUEKey(ctx, opaqueRegistrationKey(uid))
	if err != nil {
		return nil, err
	}
	var session OPAQUERegistrationSession
	if err := json.Unmarshal(encoded, &session); err != nil {
		return nil, fmt.Errorf("unmarshal opaque registration session: %w", err)
	}
	return &session, nil
}

// SaveOPAQUELoginSession 保存当前 AuthFlow 的短期 OPAQUE 登录会话（单槽覆写，带 TTL）。
func (cm *Manager) SaveOPAQUELoginSession(ctx context.Context, session *OPAQUELoginSession, ttl time.Duration) error {
	if session == nil || session.FlowID == "" || session.Connection == "" || ttl <= 0 {
		return errors.New("opaque login session is invalid")
	}
	data, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("marshal opaque login session: %w", err)
	}
	return cm.redis.Set(ctx, opaqueLoginKey(session.FlowID), string(data), ttl)
}

// ConsumeOPAQUELoginSession 原子读取并删除当前 AuthFlow 的 OPAQUE 登录会话（防重放）。
func (cm *Manager) ConsumeOPAQUELoginSession(ctx context.Context, flowID string) (*OPAQUELoginSession, error) {
	if flowID == "" {
		return nil, ErrOPAQUESessionNotFound
	}
	encoded, err := cm.consumeOPAQUEKey(ctx, opaqueLoginKey(flowID))
	if err != nil {
		return nil, err
	}
	var session OPAQUELoginSession
	if err := json.Unmarshal(encoded, &session); err != nil {
		return nil, fmt.Errorf("unmarshal opaque login session: %w", err)
	}
	return &session, nil
}

func (cm *Manager) consumeOPAQUEKey(ctx context.Context, key string) ([]byte, error) {
	value, err := cm.redis.Eval(ctx, consumeOPAQUESessionScript, []string{key})
	if err != nil {
		if errors.Is(err, pkgredis.ErrNil) {
			return nil, ErrOPAQUESessionNotFound
		}
		return nil, fmt.Errorf("consume opaque session: %w", err)
	}
	switch v := value.(type) {
	case string:
		return []byte(v), nil
	case []byte:
		return v, nil
	default:
		return nil, fmt.Errorf("consume opaque session: unexpected redis value %T", value)
	}
}

func opaqueRegistrationKey(uid string) string {
	return config.GetCacheKeyPrefix("opaque_reg") + uid
}

func opaqueLoginKey(flowID string) string {
	return config.GetCacheKeyPrefix("opaque_login") + flowID
}
