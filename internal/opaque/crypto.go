package opaque

import (
	"fmt"

	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/common/crypto/kdf"
	"github.com/heliantheons/common/crypto/password"
	"github.com/heliantheons/common/crypto/symmetric"
)

const (
	akeKeyDerivationInfo  = "aegis-opaque-ake-sk-v1"
	sessionMACKeyInfo     = "aegis-opaque-session-mac-v1"
	oprfSeedDerivationKey = "aegis-opaque-oprf-seed-v1"
)

// newOPAQUEKeys 保留 Aegis 的派生标签；OPAQUE 和 HKDF 运算由 common/crypto 提供。
func newOPAQUEKeys(salt, ikm []byte) (*password.OPAQUEServer, []byte, error) {
	akeMaterial, err := kdf.HKDFSHA512(ikm, salt, akeKeyDerivationInfo, password.OPAQUESeedSize)
	if err != nil {
		return nil, nil, fmt.Errorf("derive opaque ake key: %w", err)
	}
	defer clear(akeMaterial)
	oprfSeed, err := kdf.HKDFSHA512(ikm, salt, oprfSeedDerivationKey, password.OPAQUESeedSize)
	if err != nil {
		return nil, nil, fmt.Errorf("derive opaque oprf seed: %w", err)
	}
	defer clear(oprfSeed)
	server, err := password.NewOPAQUEServer(ServerIdentity, akeMaterial, akeKeyDerivationInfo, oprfSeed)
	if err != nil {
		return nil, nil, err
	}
	macKey, err := kdf.HKDFSHA512(ikm, salt, sessionMACKeyInfo, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("derive opaque session MAC key: %w", err)
	}
	return server, macKey, nil
}

// MAC 状态用独立 HKDF 密钥密封，AAD 绑定全部会话字段；Redis 泄露不暴露 KE3。
func (s *Service) sealClientMAC(session *cache.OPAQUELoginSession, mac []byte) ([]byte, error) {
	aad, err := sessionMACAAD(session)
	if err != nil {
		return nil, err
	}
	return symmetric.EncryptAESGCM(s.sessionMACKey, mac, string(aad))
}

func (s *Service) openClientMAC(session *cache.OPAQUELoginSession) ([]byte, error) {
	aad, err := sessionMACAAD(session)
	if err != nil {
		return nil, err
	}
	mac, err := symmetric.DecryptAESGCM(s.sessionMACKey, session.ExpectedClientMAC, string(aad))
	if err != nil {
		return nil, fmt.Errorf("authenticate opaque session state: %w", err)
	}
	return mac, nil
}
