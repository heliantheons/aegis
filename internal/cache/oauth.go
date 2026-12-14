package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-json-experiment/json"

	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	pkgredis "github.com/heliantheons/common/redis"
)

// SaveOAuthTransaction persists a short-lived upstream OAuth transaction by its random state.
func (cm *Manager) SaveOAuthTransaction(ctx context.Context, tx *idp.OAuthTransaction, ttl time.Duration) error {
	if tx == nil || tx.State == "" || ttl <= 0 {
		return errors.New("oauth transaction or ttl is invalid")
	}
	data, err := json.Marshal(tx)
	if err != nil {
		return fmt.Errorf("marshal oauth transaction: %w", err)
	}
	return cm.redis.Set(ctx, oauthTransactionKey(tx.State), string(data), ttl)
}

// ConsumeOAuthTransaction atomically reads and deletes a state transaction.
func (cm *Manager) ConsumeOAuthTransaction(ctx context.Context, state string) (*idp.OAuthTransaction, error) {
	if state == "" {
		return nil, ErrNotFound
	}
	encoded, err := cm.getDel(ctx, oauthTransactionKey(state))
	if err != nil {
		if errors.Is(err, pkgredis.ErrNil) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("consume oauth transaction: %w", err)
	}

	var tx idp.OAuthTransaction
	if err := json.Unmarshal(encoded, &tx); err != nil {
		return nil, fmt.Errorf("unmarshal oauth transaction: %w", err)
	}
	return &tx, nil
}

func oauthTransactionKey(state string) string {
	return config.GetCacheKeyPrefix("oauth_state") + state
}
