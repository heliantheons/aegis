package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-json-experiment/json"

	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/common/logger"
	pkgredis "github.com/heliantheons/common/redis"
)

// ==================== AuthCode（Redis）====================

// SetAuthCode 以授权码为 key 保存终态 AuthFlow JSON（带 TTL）
func (cm *Manager) SetAuthCode(ctx context.Context, code string, data []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("auth code ttl must be positive: %v", ttl)
	}
	prefix := config.GetCacheKeyPrefix("auth_code")
	return cm.redis.Set(ctx, prefix+code, string(data), ttl)
}

// ConsumeAuthCode 原子消费授权码并返回终态 AuthFlow JSON（读取并删除，防止重放攻击）
// 使用 Lua 脚本保证 get-and-delete 的原子性，授权码只能被消费一次
func (cm *Manager) ConsumeAuthCode(ctx context.Context, code string) ([]byte, error) {
	key := config.GetCacheKeyPrefix("auth_code") + code
	data, err := cm.getDel(ctx, key)
	if err != nil {
		if errors.Is(err, pkgredis.ErrNil) {
			logger.Warnf("[Token] 授权码消费失败 - 原因: code 已使用或不存在 (Redis key 不存在)")
			return nil, ErrNotFound
		}
		logger.Errorf("[Token] 授权码消费失败 - Redis eval 错误: %v", err)
		return nil, fmt.Errorf("consume auth code failed: %w", err)
	}
	return data, nil
}

// ==================== RefreshToken（Redis）====================

// RefreshToken 刷新令牌
type RefreshToken struct {
	Token        string     `json:"token"`
	OpenID       string     `json:"openid"`
	ClientID     string     `json:"client_id"`
	Audience     string     `json:"audience"`
	Scope        string     `json:"scope"`
	ExpiresAt    time.Time  `json:"expires_at"`               // 沉寂过期（每次使用可延长）
	MaxExpiresAt *time.Time `json:"max_expires_at,omitempty"` // 绝对过期（从创建起，不可延长），nil=不限制
	Revoked      bool       `json:"revoked"`
	CreatedAt    time.Time  `json:"created_at"`
}

// SetRefreshToken 保存刷新令牌
func (cm *Manager) SetRefreshToken(ctx context.Context, token *RefreshToken) error {
	rtPrefix := config.GetCacheKeyPrefix("refresh_token")
	userPrefix := config.GetCacheKeyPrefix("user_token")

	ttl := time.Until(token.ExpiresAt)
	if ttl <= 0 {
		return fmt.Errorf("refresh token already expired, ExpiresAt: %v", token.ExpiresAt)
	}

	data, err := json.Marshal(token)
	if err != nil {
		return err
	}

	if err := cm.redis.Set(ctx, rtPrefix+token.Token, string(data), ttl); err != nil {
		return err
	}

	// 添加到用户的 token 集合
	return cm.redis.SAdd(ctx, userPrefix+token.OpenID, token.Token)
}

// GetRefreshToken 获取刷新令牌
func (cm *Manager) GetRefreshToken(ctx context.Context, token string) (*RefreshToken, error) {
	prefix := config.GetCacheKeyPrefix("refresh_token")
	data, err := cm.redis.Get(ctx, prefix+token)
	if err != nil {
		logger.Errorf("[Manager] GetRefreshToken redis get failed: %v", err)
		return nil, ErrNotFound
	}

	var rt RefreshToken
	if err := json.Unmarshal([]byte(data), &rt); err != nil {
		return nil, err
	}

	if time.Now().After(rt.ExpiresAt) {
		return nil, ErrRefreshTokenExpired
	}

	if rt.Revoked {
		return nil, ErrRefreshTokenRevoked
	}

	return &rt, nil
}

// DelRefreshToken 撤销刷新令牌
func (cm *Manager) DelRefreshToken(ctx context.Context, token string) error {
	prefix := config.GetCacheKeyPrefix("refresh_token")
	data, err := cm.redis.Get(ctx, prefix+token)
	if err != nil {
		logger.Warnf("[Manager] RevokeRefreshToken redis get failed (token may have expired): %v", err)
		return fmt.Errorf("get refresh token for revocation: %w", err)
	}

	var rt RefreshToken
	if err := json.Unmarshal([]byte(data), &rt); err != nil {
		return err
	}

	rt.Revoked = true
	newData, err := json.Marshal(rt)
	if err != nil {
		return fmt.Errorf("marshal refresh token: %w", err)
	}

	remaining := time.Until(rt.ExpiresAt)
	if remaining <= 0 {
		// token 已过期，无需再保存
		return nil
	}

	return cm.redis.Set(ctx, prefix+token, string(newData), remaining)
}

// DelUserRefreshTokens 撤销用户所有刷新令牌
func (cm *Manager) DelUserRefreshTokens(ctx context.Context, openid string) error {
	prefix := config.GetCacheKeyPrefix("user_token")
	tokens, err := cm.redis.SMembers(ctx, prefix+openid)
	if err != nil {
		logger.Errorf("[Manager] RevokeUserRefreshTokens redis smembers failed: %v", err)
		return fmt.Errorf("list user refresh tokens: %w", err)
	}

	var errs []error
	for _, token := range tokens {
		if err := cm.DelRefreshToken(ctx, token); err != nil {
			logger.Warnf("[Manager] revoke refresh token failed: %v", err)
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("failed to revoke %d/%d tokens: %w", len(errs), len(tokens), errors.Join(errs...))
	}
	return nil
}

// ListRefreshTokens 列出用户的刷新令牌
func (cm *Manager) ListRefreshTokens(ctx context.Context, openid, clientID string) ([]*RefreshToken, error) {
	prefix := config.GetCacheKeyPrefix("user_token")
	tokens, err := cm.redis.SMembers(ctx, prefix+openid)
	if err != nil {
		logger.Errorf("[Manager] ListUserRefreshTokens redis smembers failed: %v", err)
		return nil, fmt.Errorf("list user refresh tokens: %w", err)
	}

	var result []*RefreshToken
	for _, token := range tokens {
		rt, err := cm.GetRefreshToken(ctx, token)
		if err != nil {
			// 过期或已撤销的 token 跳过（属于正常清理场景）
			continue
		}
		if clientID == "" || rt.ClientID == clientID {
			result = append(result, rt)
		}
	}

	return result, nil
}

// ==================== ChallengeToken（Redis 一次性 JTI 校验）====================

// SetChallengeToken 在签发 ChallengeToken 时将 jti 持久化到 Redis（带有效期 TTL）。
func (cm *Manager) SetChallengeToken(ctx context.Context, jti string, ttl time.Duration) error {
	if jti == "" || ttl <= 0 {
		return fmt.Errorf("challenge token jti or ttl is invalid")
	}
	return cm.redis.Set(ctx, challengeTokenKey(jti), "1", ttl)
}

// ConsumeChallengeToken 原子校验并消费 ChallengeToken 的 jti（读取并删除，防止重放）。
func (cm *Manager) ConsumeChallengeToken(ctx context.Context, jti string) error {
	if jti == "" {
		return ErrNotFound
	}
	if _, err := cm.getDel(ctx, challengeTokenKey(jti)); err != nil {
		if errors.Is(err, pkgredis.ErrNil) {
			return ErrNotFound
		}
		return fmt.Errorf("consume challenge token: %w", err)
	}
	return nil
}

func challengeTokenKey(jti string) string {
	return config.GetCacheKeyPrefix("challenge_token") + jti
}
