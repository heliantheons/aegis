package token

import (
	"context"
	"encoding/base64"
	"fmt"

	tokendef "github.com/heliantheons/aegis-go/utilities/token"
)

// PublicKeyInfo 单个公钥信息
type PublicKeyInfo struct {
	Version   string `json:"version"`    // PASETO 版本（v4）
	Purpose   string `json:"purpose"`    // 用途（public）
	PublicKey string `json:"public_key"` // Base64 编码的公钥
}

// PublicKeysResponse PASETO 公钥响应（支持密钥轮换）
type PublicKeysResponse struct {
	Main PublicKeyInfo   `json:"main"` // 当前主密钥（用于签发新 token）
	Keys []PublicKeyInfo `json:"keys"` // 所有有效公钥（包括主密钥和轮换中的旧密钥，用于验证）
}

// GetPublicKeys 获取 PASETO 公钥（根据 client_id 返回其所属域的所有有效公钥）。
func (s *Service) GetPublicKeys(ctx context.Context, clientID string) (*PublicKeysResponse, error) {
	app, err := s.cache.GetApplication(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}

	domain, err := s.cache.GetDomain(ctx, app.DomainID)
	if err != nil {
		return nil, fmt.Errorf("domain not found: %w", err)
	}

	main := PublicKeyInfo{
		Version:   tokendef.PasetoVersion,
		Purpose:   tokendef.PasetoPurpose,
		PublicKey: base64.StdEncoding.EncodeToString(domain.Keys.Main.PublicKey),
	}

	keyInfos := make([]PublicKeyInfo, 0, len(domain.Keys.Keys))
	for _, k := range domain.Keys.Keys {
		keyInfos = append(keyInfos, PublicKeyInfo{
			Version:   tokendef.PasetoVersion,
			Purpose:   tokendef.PasetoPurpose,
			PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey),
		})
	}

	return &PublicKeysResponse{
		Main: main,
		Keys: keyInfos,
	}, nil
}
