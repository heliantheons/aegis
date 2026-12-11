// Package opaque implements RFC 9807 OPAQUE password registration and authentication.
package opaque

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-json-experiment/json"

	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/crypto/password"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/logger"
)

const (
	// ServerIdentity OPAQUE 服务端标识，与前端 @serenity-kit/opaque 的 identifiers.server 对齐。
	ServerIdentity = "aegis"
	// Suite 编入固定 KSF 参数，避免参数变更后无提示使用旧密码记录。
	// Suite 当前使用的 RFC 9807 密码套件标识。
	Suite = "OPAQUE-Ristretto255-SHA512-Argon2id-m65536-t3-p4-v1"

	// RegistrationSessionTTL OPAQUE 密码注册/重置两步会话有效期。
	RegistrationSessionTTL = 60 * time.Second
	// LoginSessionTTL OPAQUE 密码登录两步会话有效期。
	LoginSessionTTL = 60 * time.Second

	passwordCredPrefix = "password:"
	passwordCredLabel  = "Password"
)

var (
	ErrSessionNotFound    = errors.New("opaque session not found or expired")
	ErrInvalidMessage     = errors.New("invalid opaque protocol message")
	ErrInvalidCredentials = errors.New("invalid credentials")
)

// CredentialStore 封装 Hermes t_user_credential 读写能力。
type CredentialStore interface {
	ListUserCredentialsByType(ctx context.Context, openid, credType string) ([]models.UserCredential, error)
	CreateCredential(ctx context.Context, cred *models.UserCredential) error
	PatchCredential(ctx context.Context, credentialID string, updates map[string]any) error
}

// SessionStore 封装 Redis OPAQUE 短期会话存储。
type SessionStore interface {
	SaveOPAQUERegistrationSession(ctx context.Context, uid string, session *cache.OPAQUERegistrationSession, ttl time.Duration) error
	ConsumeOPAQUERegistrationSession(ctx context.Context, uid string) (*cache.OPAQUERegistrationSession, error)
	SaveOPAQUELoginSession(ctx context.Context, session *cache.OPAQUELoginSession, ttl time.Duration) error
	ConsumeOPAQUELoginSession(ctx context.Context, flowID string) (*cache.OPAQUELoginSession, error)
}

// LoginSubject 由 IDP Provider 解析出的待认证主体信息。
type LoginSubject struct {
	OpenID   string
	TOpenID  string
	Nickname string
	Email    string
	Picture  string
	Active   bool
}

// Service 提供无明文密码的 OPAQUE 注册与登录能力。
type Service struct {
	server        *password.OPAQUEServer
	sessionMACKey []byte
	creds         CredentialStore
	sessions      SessionStore
}

// NewServiceFromSeed 从 48 字节主 Seed（16B salt + 32B key）确定性派生 OPAQUE 服务端密钥并初始化服务。
func NewServiceFromSeed(seed []byte, creds CredentialStore, sessions SessionStore) (*Service, error) {
	if len(seed) != 48 {
		return nil, fmt.Errorf("opaque master seed must be 48 bytes, got %d", len(seed))
	}
	if creds == nil || sessions == nil {
		return nil, errors.New("opaque service dependencies are required")
	}

	server, macKey, err := newOPAQUEKeys(seed[:16], seed[16:])
	if err != nil {
		return nil, err
	}
	return &Service{server: server, sessionMACKey: macKey, creds: creds, sessions: sessions}, nil
}

// BeginRegistration 处理 OPAQUE 注册/重置密码第一步（blinded RegistrationRequest → RegistrationResponse）。
func (s *Service) BeginRegistration(ctx context.Context, openid, registrationRequestB64 string) (uid, registrationResponseB64 string, err error) {
	if openid == "" {
		return "", "", errors.New("openid is required")
	}

	rawReq, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(registrationRequestB64))
	if err != nil {
		return "", "", fmt.Errorf("%w: decode registration_request: %w", ErrInvalidMessage, err)
	}
	resp, err := s.server.RegistrationResponse(rawReq, []byte(openid))
	if err != nil {
		if errors.Is(err, password.ErrInvalidOPAQUEMessage) {
			return "", "", fmt.Errorf("%w: %w", ErrInvalidMessage, err)
		}
		return "", "", err
	}

	uid = helpers.GenerateID(16)
	if err := s.sessions.SaveOPAQUERegistrationSession(ctx, uid, &cache.OPAQUERegistrationSession{
		OpenID: openid,
	}, RegistrationSessionTTL); err != nil {
		return "", "", fmt.Errorf("save opaque registration session: %w", err)
	}

	return uid, base64.RawURLEncoding.EncodeToString(resp), nil
}

// FinishRegistration 处理 OPAQUE 注册/重置密码第二步：消费会话、校验记录并持久化到 t_user_credential。
func (s *Service) FinishRegistration(ctx context.Context, uid, registrationRecordB64 string) (string, error) {

	session, err := s.sessions.ConsumeOPAQUERegistrationSession(ctx, uid)
	if err != nil {
		if errors.Is(err, cache.ErrOPAQUESessionNotFound) {
			return "", ErrSessionNotFound
		}
		return "", err
	}

	trimmedRecord := strings.TrimSpace(registrationRecordB64)
	rawRecord, err := base64.RawURLEncoding.DecodeString(trimmedRecord)
	if err != nil {
		return "", fmt.Errorf("%w: decode registration_record: %w", ErrInvalidMessage, err)
	}
	if _, err := s.server.ParseRecord(rawRecord); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidMessage, err)
	}

	secretJSON, err := json.Marshal(&models.PasswordSecret{
		Suite:  Suite,
		Record: trimmedRecord,
	})
	if err != nil {
		return "", fmt.Errorf("marshal password secret: %w", err)
	}

	if err := s.upsertPasswordCredential(ctx, session.OpenID, string(secretJSON)); err != nil {
		return "", err
	}

	return session.OpenID, nil
}

// BeginLogin 处理 OPAQUE KE1 → KE2，按当前 AuthFlow 单槽覆写一次性认证状态。
// 不存在、禁用或无密码的用户使用随机伪记录；系统故障不伪装成错误密码。
func (s *Service) BeginLogin(ctx context.Context, flowID, connection, principal, ke1B64 string, subject *LoginSubject) (ke2B64 string, err error) {
	if flowID == "" || connection == "" || principal == "" {
		return "", ErrInvalidMessage
	}
	rawKE1, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ke1B64))
	if err != nil {
		return "", fmt.Errorf("%w: decode ke1: %w", ErrInvalidMessage, err)
	}
	ke1, err := s.server.ParseKE1(rawKE1)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidMessage, err)
	}

	record, credentialIdentifier, credID, isFake, err := s.resolveClientRecord(ctx, connection, principal, subject)
	if err != nil {
		return "", err
	}
	ke2, expectedMAC, err := s.server.GenerateKE2(ke1, credentialIdentifier, record)
	if err != nil {
		return "", err
	}
	defer clear(expectedMAC)

	session := &cache.OPAQUELoginSession{
		FlowID: flowID, Connection: connection, Principal: principal, Fake: isFake,
	}
	if !isFake {
		session.OpenID = subject.OpenID
		session.TOpenID = subject.TOpenID
		session.Nickname = subject.Nickname
		session.Email = subject.Email
		session.Picture = subject.Picture
		session.CredentialID = credID
	}
	session.ExpectedClientMAC, err = s.sealClientMAC(session, expectedMAC)
	if err != nil {
		return "", err
	}
	if err := s.sessions.SaveOPAQUELoginSession(ctx, session, LoginSessionTTL); err != nil {
		return "", fmt.Errorf("save opaque login session: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(ke2), nil
}

// FinishLogin 原子消费当前 AuthFlow 的 OPAQUE 会话并验证 KE3。
func (s *Service) FinishLogin(ctx context.Context, flowID, connection, principal, ke3B64 string) (*models.TUserInfo, error) {
	if flowID == "" {
		return nil, ErrInvalidCredentials
	}
	session, err := s.sessions.ConsumeOPAQUELoginSession(ctx, flowID)
	if err != nil {
		if errors.Is(err, cache.ErrOPAQUESessionNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("consume opaque login session: %w", err)
	}
	if session.FlowID != flowID || session.Connection != connection || session.Principal != principal || session.Fake {
		return nil, ErrInvalidCredentials
	}
	expectedMAC, err := s.openClientMAC(session)
	if err != nil {
		return nil, err
	}
	defer clear(expectedMAC)
	rawKE3, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ke3B64))
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	if err := s.server.VerifyKE3(rawKE3, expectedMAC); err != nil {
		return nil, ErrInvalidCredentials
	}
	if session.CredentialID != "" {
		if err := s.creds.PatchCredential(ctx, session.CredentialID, map[string]any{"last_used_at": time.Now()}); err != nil {
			logger.Warnf("[OPAQUE] 更新密码凭证最后使用时间失败: openid=%s err=%v", session.OpenID, err)
		}
	}
	return &models.TUserInfo{
		TOpenID: session.TOpenID, Nickname: session.Nickname, Email: session.Email, Picture: session.Picture,
	}, nil
}

// HasPassword 检查用户是否已设置启用的当前套件 OPAQUE 密码凭证。
func (s *Service) HasPassword(ctx context.Context, openid string) (bool, error) {
	if openid == "" {
		return false, nil
	}
	creds, err := s.creds.ListUserCredentialsByType(ctx, openid, string(models.CredentialTypePassword))
	if err != nil {
		return false, err
	}
	for _, cred := range creds {
		if !cred.Enabled || cred.Secret == "" {
			continue
		}
		if _, err := s.parsePasswordSecret(cred.Secret); err == nil {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) resolveClientRecord(ctx context.Context, connection, principal string, subject *LoginSubject) (*password.OPAQUERecord, []byte, string, bool, error) {
	if subject != nil && subject.Active && subject.OpenID != "" {
		record, credID, err := s.loadPasswordRecord(ctx, subject.OpenID)
		if err != nil {
			return nil, nil, "", false, err
		}
		if record != nil {
			return record, []byte(subject.OpenID), credID, false, nil
		}
	}
	fakeRecord, err := s.server.FakeRecord()
	return fakeRecord, []byte("fake:" + connection + ":" + principal), "", true, err
}

func (s *Service) loadPasswordRecord(ctx context.Context, openid string) (*password.OPAQUERecord, string, error) {
	creds, err := s.creds.ListUserCredentialsByType(ctx, openid, string(models.CredentialTypePassword))
	if err != nil {
		return nil, "", fmt.Errorf("load opaque password credential: %w", err)
	}
	for _, cred := range creds {
		if !cred.Enabled {
			continue
		}
		record, err := s.parsePasswordSecret(cred.Secret)
		if err != nil {
			return nil, "", err
		}
		if cred.CredentialID != nil {
			return record, *cred.CredentialID, nil
		}
		return record, "", nil
	}
	return nil, "", nil
}

func (s *Service) parsePasswordSecret(rawSecret string) (*password.OPAQUERecord, error) {
	var secret models.PasswordSecret
	if err := json.Unmarshal([]byte(rawSecret), &secret); err != nil {
		return nil, fmt.Errorf("decode opaque password secret: %w", err)
	}
	if secret.Suite != Suite || secret.Record == "" {
		return nil, errors.New("invalid opaque password suite or record")
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret.Record)
	if err != nil {
		return nil, fmt.Errorf("decode opaque password record: %w", err)
	}
	record, err := s.server.ParseRecord(raw)
	if err != nil {
		return nil, fmt.Errorf("deserialize stored opaque password record: %w", err)
	}
	return record, nil
}

func (s *Service) upsertPasswordCredential(ctx context.Context, openid, secretJSON string) error {
	existing, err := s.creds.ListUserCredentialsByType(ctx, openid, string(models.CredentialTypePassword))
	if err != nil {
		return fmt.Errorf("lookup password credential before write: %w", err)
	}
	for _, cred := range existing {
		if cred.CredentialID != nil && *cred.CredentialID != "" {
			return s.creds.PatchCredential(ctx, *cred.CredentialID, map[string]any{"secret": secretJSON, "enabled": true})
		}
	}
	credID := passwordCredPrefix + openid
	return s.creds.CreateCredential(ctx, &models.UserCredential{
		OpenID: openid, Type: string(models.CredentialTypePassword), CredentialID: &credID,
		Label: passwordCredLabel, Enabled: true, Secret: secretJSON,
	})
}

func sessionMACAAD(session *cache.OPAQUELoginSession) ([]byte, error) {
	binding := *session
	binding.ExpectedClientMAC = nil
	return json.Marshal(binding)
}
