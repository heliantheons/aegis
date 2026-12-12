package token

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/logger"
)

// IssueRefreshToken 为指定用户、应用和 audience 签发并持久化 Refresh Token。
func (s *Service) IssueRefreshToken(
	ctx context.Context,
	openID string,
	app *models.Application,
	audience, scope string,
) (*cache.RefreshToken, error) {
	if app.RefreshTokenExpiresIn == 0 {
		return nil, autherrors.NewInvalidRequestf("refresh_token_expires_in not configured for application %s", app.AppID)
	}
	refreshExpiresIn := uintSecToDuration(app.RefreshTokenExpiresIn)
	absoluteExpiresIn := uintSecToDuration(app.RefreshTokenAbsoluteExpiresIn)

	if s.pool != nil {
		clientID := app.AppID
		s.pool.GoWithContext(ctx, func(ctx context.Context) {
			s.cleanupOldRefreshTokens(ctx, openID, clientID)
		})
	}

	tokenValue, err := generateRefreshTokenValue()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	now := time.Now()
	rt := &cache.RefreshToken{
		Token:     tokenValue,
		OpenID:    openID,
		ClientID:  app.AppID,
		Audience:  audience,
		Scope:     scope,
		ExpiresAt: now.Add(refreshExpiresIn),
		CreatedAt: now,
	}
	if absoluteExpiresIn > 0 {
		maxAt := now.Add(absoluteExpiresIn)
		rt.MaxExpiresAt = &maxAt
	}

	if err := s.cache.SetRefreshToken(ctx, rt); err != nil {
		return nil, fmt.Errorf("save refresh token failed: %w", err)
	}
	return rt, nil
}

// GetRefreshToken 查询 Refresh Token 元数据。
func (s *Service) GetRefreshToken(ctx context.Context, raw string) (*cache.RefreshToken, error) {
	return s.cache.GetRefreshToken(ctx, raw)
}

// ValidateRefreshToken 加载并校验 Refresh Token 的有效性、client_id 归属与过期状态。
func (s *Service) ValidateRefreshToken(ctx context.Context, raw, clientID string, now time.Time) (*cache.RefreshToken, error) {
	rt, err := s.cache.GetRefreshToken(ctx, raw)
	if err != nil {
		return nil, autherrors.NewInvalidGrant("invalid refresh token")
	}
	if clientID != rt.ClientID {
		return nil, autherrors.NewInvalidGrant("client_id mismatch")
	}
	if rt.MaxExpiresAt != nil && now.After(*rt.MaxExpiresAt) {
		return nil, autherrors.NewInvalidGrant("refresh token expired (absolute)")
	}
	if now.After(rt.ExpiresAt) {
		return nil, autherrors.NewInvalidGrant("refresh token expired (sliding)")
	}
	return rt, nil
}

// ExtendRefreshToken 按应用配置的滑动窗口延长 Refresh Token 有效期（不超过绝对过期时间）。
func (s *Service) ExtendRefreshToken(ctx context.Context, rt *cache.RefreshToken, app *models.Application, now time.Time) error {
	sliding := uintSecToDuration(app.RefreshTokenExpiresIn)
	if sliding <= 0 {
		return nil
	}
	newExpiresAt := now.Add(sliding)
	if rt.MaxExpiresAt != nil && newExpiresAt.After(*rt.MaxExpiresAt) {
		newExpiresAt = *rt.MaxExpiresAt
	}
	rt.ExpiresAt = newExpiresAt
	if err := s.cache.SetRefreshToken(ctx, rt); err != nil {
		return fmt.Errorf("extend refresh token: %w", err)
	}
	return nil
}

// RevokeRefreshToken 撤销单个 Refresh Token。
func (s *Service) RevokeRefreshToken(ctx context.Context, raw string) error {
	return s.cache.DelRefreshToken(ctx, raw)
}

// RevokeUserRefreshTokens 撤销用户全部 Refresh Token。
func (s *Service) RevokeUserRefreshTokens(ctx context.Context, openID string) error {
	return s.cache.DelUserRefreshTokens(ctx, openID)
}

func (s *Service) cleanupOldRefreshTokens(ctx context.Context, openID, clientID string) {
	maxTokens := config.Cfg().GetInt("aegis.max-refresh-token")
	if maxTokens <= 0 {
		maxTokens = 10
	}

	tokens, err := s.cache.ListRefreshTokens(ctx, openID, clientID)
	if err != nil {
		return
	}

	if len(tokens) >= maxTokens {
		for i := maxTokens - 1; i < len(tokens); i++ {
			if err := s.cache.DelRefreshToken(ctx, tokens[i].Token); err != nil {
				logger.Warnf("revoke refresh token failed: %v", err)
			}
		}
	}
}

func generateRefreshTokenValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate refresh token value: %w", err)
	}
	return hex.EncodeToString(b), nil
}
