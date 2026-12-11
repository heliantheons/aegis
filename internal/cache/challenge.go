package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/types"
	pkgredis "github.com/heliantheons/common/redis"
)

// ==================== Challenge（Redis 临时会话）====================

// SaveChallenge 保存 Challenge
func (cm *Manager) SaveChallenge(ctx context.Context, challenge *types.Challenge) error {
	prefix := config.GetCacheKeyPrefix("challenge")

	data, err := challenge.MarshalForStorage()
	if err != nil {
		return err
	}

	ttl := time.Until(challenge.ExpiresAt)
	if ttl <= 0 {
		ttl = config.GetChallengeBusinessExpiresIn()
	}

	return cm.redis.Set(ctx, prefix+challenge.ID, string(data), ttl)
}

// GetChallenge 获取 Challenge
func (cm *Manager) GetChallenge(ctx context.Context, challengeID string) (*types.Challenge, error) {
	prefix := config.GetCacheKeyPrefix("challenge")
	data, err := cm.redis.Get(ctx, prefix+challengeID)
	if err != nil {
		return nil, fmt.Errorf("challenge not found")
	}

	var challenge types.Challenge
	if err := challenge.UnmarshalFromStorage([]byte(data)); err != nil {
		return nil, err
	}

	return &challenge, nil
}

// DeleteChallenge 删除 Challenge
func (cm *Manager) DeleteChallenge(ctx context.Context, challengeID string) error {
	prefix := config.GetCacheKeyPrefix("challenge")
	return cm.redis.Del(ctx, prefix+challengeID)
}

// ==================== OTP（Redis）====================

// SaveOTP 保存验证码
func (cm *Manager) SaveOTP(ctx context.Context, key, code string) error {
	prefix := config.GetCacheKeyPrefix("otp")
	expiresIn := config.GetOTPExpiresIn()
	return cm.redis.Set(ctx, prefix+key, code, expiresIn)
}

// GetOTP 获取验证码
func (cm *Manager) GetOTP(ctx context.Context, key string) (string, error) {
	prefix := config.GetCacheKeyPrefix("otp")
	code, err := cm.redis.Get(ctx, prefix+key)
	if err != nil {
		return "", ErrOTPNotFound
	}
	return code, nil
}

// DeleteOTP 删除验证码
func (cm *Manager) DeleteOTP(ctx context.Context, key string) error {
	prefix := config.GetCacheKeyPrefix("otp")
	return cm.redis.Del(ctx, prefix+key)
}

// ==================== ChallengeToken（Redis 一次性 JTI 凭证）====================

const consumeChallengeTokenScript = `
local value = redis.call("GET", KEYS[1])
if not value then
  return nil
end
redis.call("DEL", KEYS[1])
return value
`

// SaveChallengeToken 在签发 ChallengeToken 时将 jti 持久化到 Redis（带有效期 TTL）。
func (cm *Manager) SaveChallengeToken(ctx context.Context, jti string, ttl time.Duration) error {
	if jti == "" || ttl <= 0 {
		return fmt.Errorf("challenge token jti or ttl is invalid")
	}
	return cm.redis.Set(ctx, challengeTokenKey(jti), "1", ttl)
}

// ConsumeChallengeToken 原子校验并消费 ChallengeToken 的 jti（读取并删除，防止重放）。
func (cm *Manager) ConsumeChallengeToken(ctx context.Context, jti string) error {
	if jti == "" {
		return ErrChallengeTokenNotFound
	}
	_, err := cm.redis.Eval(ctx, consumeChallengeTokenScript, []string{challengeTokenKey(jti)})
	if err != nil {
		if errors.Is(err, pkgredis.ErrNil) {
			return ErrChallengeTokenNotFound
		}
		return fmt.Errorf("consume challenge token: %w", err)
	}
	return nil
}

func challengeTokenKey(jti string) string {
	return config.GetCacheKeyPrefix("challenge_token") + jti
}
