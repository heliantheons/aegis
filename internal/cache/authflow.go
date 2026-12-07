package cache

import (
	"context"

	"github.com/heliantheons/aegis/config"
)

// ==================== AuthFlow（Redis）====================

// SaveAuthFlow 保存 AuthFlow
func (cm *Manager) SaveAuthFlow(ctx context.Context, flowID string, data []byte) error {
	prefix := config.GetCacheKeyPrefix("auth_flow")
	expiresIn := config.GetAuthFlowExpiresIn()
	return cm.redis.Set(ctx, prefix+flowID, string(data), expiresIn)
}

// GetAuthFlow 获取 AuthFlow
func (cm *Manager) GetAuthFlow(ctx context.Context, flowID string) ([]byte, error) {
	prefix := config.GetCacheKeyPrefix("auth_flow")
	data, err := cm.redis.Get(ctx, prefix+flowID)
	if err != nil {
		return nil, ErrAuthFlowNotFound
	}
	return []byte(data), nil
}

// DeleteAuthFlow 删除登录态 AuthFlow
func (cm *Manager) DeleteAuthFlow(ctx context.Context, flowID string) error {
	prefix := config.GetCacheKeyPrefix("auth_flow")
	return cm.redis.Del(ctx, prefix+flowID)
}
