package token

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"aidanwoods.dev/go-paseto"

	pkgtoken "github.com/heliantheons/aegis-go/service"
	"github.com/heliantheons/aegis-go/utilities/key"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/common/async"
)

// Service is the token service that handles issuing and verifying all token types.
type Service struct {
	issuer string
	cache  *cache.Manager
	pool   *async.Pool

	domainSignProvider   key.Provider // clientID → domain PrivateKey (signing)
	domainVerifyProvider key.Provider // clientID → domain PublicKey[] (verification)
	serviceKeyProvider   key.Provider // audience → service SecretKey[] (encrypt/decrypt)
	appVerifyProvider    key.Provider // clientID → app PublicKey[] (CT verification)

	domainSigners     map[string]*Signer
	serviceEncryptors map[string]*Encryptor
	domainDecryptors  map[string]*pkgtoken.Decryptor // audience → Decryptor (signKey=domain, encryptKey=service)
	appDecryptor      *pkgtoken.Decryptor            // 应用 CAT 专用（signKey=app, 只验签, encryptKey=nil）
	serviceDecryptor  *pkgtoken.Decryptor            // 服务 CT 专用（signKey=service, 只验签, encryptKey=nil）
	mu                sync.RWMutex

	oidcOnce   sync.Once
	oidcSigner *idTokenSigner
	oidcErr    error
}

func NewService(
	cache *cache.Manager,
	domainSignProvider key.Provider,
	domainVerifyProvider key.Provider,
	serviceKeyProvider key.Provider,
	appVerifyProvider key.Provider,
	pool *async.Pool,
) *Service {
	return &Service{
		issuer:               config.GetIssuer(),
		cache:                cache,
		pool:                 pool,
		domainSignProvider:   domainSignProvider,
		domainVerifyProvider: domainVerifyProvider,
		serviceKeyProvider:   serviceKeyProvider,
		appVerifyProvider:    appVerifyProvider,
		domainSigners:        make(map[string]*Signer),
		serviceEncryptors:    make(map[string]*Encryptor),
		domainDecryptors:     make(map[string]*pkgtoken.Decryptor),
		appDecryptor:         pkgtoken.NewDecryptor("", nil, appVerifyProvider),
	}
}

func (s *Service) GetIssuer() string {
	return s.issuer
}

// SetServiceVerifyProvider 配置服务级 CT 验签公钥提供器（owner_type = service）。
func (s *Service) SetServiceVerifyProvider(provider key.Provider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if provider == nil {
		s.serviceDecryptor = nil
		return
	}
	s.serviceDecryptor = pkgtoken.NewDecryptor("", nil, provider)
}

// VerifyServiceClientToken 使用服务公钥验证后端服务签发的 CT（与 OAuth 应用 CAT 严格隔离）。
func (s *Service) VerifyServiceClientToken(ctx context.Context, tokenString string) (*ClientToken, error) {
	pasetoToken, err := tokendef.UnsafeParse(tokenString)
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}
	if tokendef.DetectType(pasetoToken) != tokendef.TokenTypeCT {
		return nil, errors.New("expected CT token")
	}
	serviceID, err := tokendef.GetClientID(pasetoToken)
	if err != nil {
		return nil, fmt.Errorf("get client_id: %w", err)
	}

	s.mu.RLock()
	decryptor := s.serviceDecryptor
	s.mu.RUnlock()
	if decryptor == nil {
		return nil, errors.New("service verify provider is not configured")
	}

	verified, err := decryptor.Verifier(serviceID).Verify(ctx, tokenString)
	if err != nil {
		return nil, fmt.Errorf("verify service signature: %w", err)
	}
	t, err := tokendef.ParseToken(verified, tokendef.TokenTypeCT)
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}
	claims, ok := t.(*ClientToken)
	if !ok {
		return nil, errors.New("expected CT token")
	}
	return claims, nil
}

// ============= Issue =============

// Issue builds, optionally encrypts the sub field, and signs any Token.
// For EncryptableToken (UAT, SSO), payload is encrypted into sub as a nested v4.local token.
// For plain tokens (SAT, Challenge), the token is signed directly.
func (s *Service) Issue(ctx context.Context, t tokendef.Token) (string, error) {
	if t.Type() == tokendef.TokenTypeCT {
		return "", fmt.Errorf("%w: CT should be issued by client using pkg/aegis/token.Issuer", tokendef.ErrUnsupportedToken)
	}

	pasetoToken, err := tokendef.Build(t)
	if err != nil {
		return "", fmt.Errorf("build token: %w", err)
	}

	if payload, ok := s.marshalPayload(t); ok {
		encryptedSub, err := s.serviceEncryptor(t.Audience()).Encrypt(ctx, payload)
		if err != nil {
			return "", fmt.Errorf("encrypt sub: %w", err)
		}
		pasetoToken.SetSubject(encryptedSub)
	}

	signer := s.domainSigner(t.ClientID())
	signed, err := signer.Sign(ctx, pasetoToken)
	if err != nil {
		return "", err
	}

	if t.Type() == tokendef.TokenTypeChallenge {
		jti, err := pasetoToken.GetJti()
		if err != nil || jti == "" {
			return "", errors.New("missing challenge token jti")
		}
		exp, err := pasetoToken.GetExpiration()
		if err != nil {
			return "", fmt.Errorf("get challenge token expiration: %w", err)
		}
		if err := s.cache.SetChallengeToken(ctx, jti, time.Until(exp)); err != nil {
			return "", fmt.Errorf("save challenge token: %w", err)
		}
	}

	return signed, nil
}

// ============= Verify =============

// Verify verifies the token signature, detects type, parses claims,
// and decrypts the sub field for tokens that carry encrypted payload (UAT, SSO).
func (s *Service) Verify(ctx context.Context, tokenString string) (Token, error) {
	pasetoToken, err := tokendef.UnsafeParse(tokenString)
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	tokenType := tokendef.DetectType(pasetoToken)

	clientID, err := tokendef.GetClientID(pasetoToken)
	if err != nil {
		return nil, fmt.Errorf("get client_id: %w", err)
	}

	if tokenType == tokendef.TokenTypeCT {
		pasetoToken, err = s.appDecryptor.Verifier(clientID).Verify(ctx, tokenString)
		if err != nil {
			return nil, fmt.Errorf("verify signature: %w", err)
		}
		return tokendef.ParseToken(pasetoToken, tokenType)
	}

	audience, err := tokendef.GetAudience(pasetoToken)
	if err != nil {
		return nil, fmt.Errorf("get audience: %w", err)
	}

	decryptor := s.domainDecryptor(audience)
	pasetoToken, err = decryptor.Verifier(clientID).Verify(ctx, tokenString)
	if err != nil {
		return nil, fmt.Errorf("verify signature: %w", err)
	}

	var t Token
	if tokenType == tokendef.TokenTypeSSO {
		t, err = ParseSSOToken(pasetoToken)
	} else {
		t, err = tokendef.ParseToken(pasetoToken, tokenType)
	}
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	if s.needsDecryption(tokenType) {
		encryptedSub := t.Subject()
		if encryptedSub == "" {
			return nil, errors.New("missing encrypted sub")
		}

		innerToken, err := decryptor.Decrypt(ctx, encryptedSub)
		if err != nil {
			return nil, fmt.Errorf("decrypt sub: %w", err)
		}

		s.applyPayload(t, innerToken)
	}

	if tokenType == tokendef.TokenTypeChallenge {
		if err := s.consumeChallengeToken(ctx, pasetoToken); err != nil {
			return nil, err
		}
	}

	return t, nil
}

func (s *Service) consumeChallengeToken(ctx context.Context, pasetoToken *paseto.Token) error {
	jti, err := pasetoToken.GetJti()
	if err != nil || jti == "" {
		return errors.New("missing challenge token jti")
	}
	if err := s.cache.ConsumeChallengeToken(ctx, jti); err != nil {
		return fmt.Errorf("consume challenge token: %w", err)
	}
	return nil
}

// ============= Lazy Component Getters =============

func (s *Service) domainSigner(clientID string) *Signer {
	s.mu.RLock()
	signer, ok := s.domainSigners[clientID]
	s.mu.RUnlock()
	if ok {
		return signer
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if signer, ok := s.domainSigners[clientID]; ok {
		return signer
	}

	signer = NewSigner(s.domainSignProvider, clientID)
	s.domainSigners[clientID] = signer
	return signer
}

func (s *Service) serviceEncryptor(audience string) *Encryptor {
	s.mu.RLock()
	encryptor, ok := s.serviceEncryptors[audience]
	s.mu.RUnlock()
	if ok {
		return encryptor
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if encryptor, ok := s.serviceEncryptors[audience]; ok {
		return encryptor
	}

	encryptor = NewEncryptor(s.serviceKeyProvider, audience)
	s.serviceEncryptors[audience] = encryptor
	return encryptor
}

func (s *Service) domainDecryptor(audience string) *pkgtoken.Decryptor {
	s.mu.RLock()
	decryptor, ok := s.domainDecryptors[audience]
	s.mu.RUnlock()
	if ok {
		return decryptor
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if decryptor, ok := s.domainDecryptors[audience]; ok {
		return decryptor
	}

	decryptor = pkgtoken.NewDecryptor(audience, s.serviceKeyProvider, s.domainVerifyProvider)
	s.domainDecryptors[audience] = decryptor
	return decryptor
}

// ============= Payload Encryption Helpers =============

// marshalPayload extracts the payload that needs encryption for UAT and SSO tokens.
func (*Service) marshalPayload(t tokendef.Token) ([]byte, bool) {
	switch v := t.(type) {
	case *tokendef.UserAccessToken:
		if !v.Identified() {
			return nil, false
		}
		data, err := v.MarshalIdentity()
		if err != nil {
			return nil, false
		}
		return data, true
	case *SSOToken:
		if v.GetIdentities() == nil {
			return nil, false
		}
		data, err := v.MarshalIdentities()
		if err != nil {
			return nil, false
		}
		return data, true
	default:
		return nil, false
	}
}

func (*Service) needsDecryption(tokenType tokendef.TokenType) bool {
	return tokenType == tokendef.TokenTypeUAT || tokenType == tokendef.TokenTypeSSO
}

func (*Service) applyPayload(t tokendef.Token, inner *paseto.Token) {
	switch v := t.(type) {
	case *tokendef.UserAccessToken:
		v.SetIdentity(inner)
	case *SSOToken:
		v.SetIdentities(inner)
	}
}
