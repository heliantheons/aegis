package token

import (
	"context"
	"fmt"
	"strings"
	"time"

	autherrors "github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/models"
)

// OIDC / OAuth 标准 Scope 常量
const (
	ScopeOpenID        = "openid"
	ScopeProfile       = "profile"
	ScopeEmail         = "email"
	ScopePhone         = "phone"
	ScopeOfflineAccess = "offline_access"
)

// IssueUserAccessToken 按应用、服务与已授 scope 签发用户访问令牌（UAT）。
func (s *Service) IssueUserAccessToken(
	ctx context.Context,
	app *models.Application,
	svc *models.Service,
	user *models.UserWithDecrypted,
	scope string,
) (string, time.Duration, error) {
	if svc.AccessTokenExpiresIn == 0 {
		return "", 0, autherrors.NewInvalidRequestf("access_token_expires_in not configured for service %s", svc.ServiceID)
	}
	accessExpiresIn := uintSecToDuration(svc.AccessTokenExpiresIn)

	scopes := parseScopeSet(scope)
	uatBuilder := NewUserAccessTokenBuilder().
		Scope(scope).
		OpenID(user.OpenID)

	if scopes[ScopeProfile] {
		uatBuilder.Nickname(user.GetNickname()).Picture(user.GetPicture())
	}
	if scopes[ScopeEmail] {
		uatBuilder.Email(user.GetEmail())
	}
	if scopes[ScopePhone] {
		uatBuilder.Phone(user.GetPhone())
	}

	uat := NewClaimsBuilder().
		Issuer(s.issuer).
		ClientID(app.AppID).
		Audience(svc.ServiceID).
		ExpiresIn(accessExpiresIn).
		Build(uatBuilder)

	accessToken, err := s.Issue(ctx, uat)
	if err != nil {
		return "", 0, fmt.Errorf("issue user access token failed: %w", err)
	}
	return accessToken, accessExpiresIn, nil
}

// IssueServiceAccessToken 签发服务访问令牌（SAT）。
func (s *Service) IssueServiceAccessToken(
	ctx context.Context,
	clientID, audience, scope string,
	expiresIn time.Duration,
) (string, error) {
	builder := NewServiceAccessTokenBuilder()
	if scope != "" {
		builder.Scope(scope)
	}
	sat := NewClaimsBuilder().
		Issuer(s.issuer).
		ClientID(clientID).
		Audience(audience).
		ExpiresIn(expiresIn).
		Build(builder)

	accessToken, err := s.Issue(ctx, sat)
	if err != nil {
		return "", fmt.Errorf("issue service access token failed: %w", err)
	}
	return accessToken, nil
}

// IssueSSOToken 签发 SSO 会话令牌。
func (s *Service) IssueSSOToken(
	ctx context.Context,
	identities map[string]string,
	expiresIn time.Duration,
) (string, error) {
	sso := NewClaimsBuilder().
		Issuer(SSOIssuer).
		ClientID(SSOClientID).
		Audience(SSOAudience).
		ExpiresIn(expiresIn).
		Build(NewSSOTokenBuilder().Identities(identities))

	return s.Issue(ctx, sso)
}

// IssueChallengeToken 签发 Challenge 验证令牌。
func (s *Service) IssueChallengeToken(
	ctx context.Context,
	clientID, audience, subject, challengeType string,
	channel ChannelType,
	expiresIn time.Duration,
) (string, error) {
	ct := NewClaimsBuilder().
		Issuer(s.issuer).
		ClientID(clientID).
		Audience(audience).
		ExpiresIn(expiresIn).
		Build(NewChallengeTokenBuilder().
			Subject(subject).
			Type(challengeType).
			Channel(channel))

	return s.Issue(ctx, ct)
}

func parseScopeSet(scope string) map[string]bool {
	fields := strings.Fields(scope)
	set := make(map[string]bool, len(fields))
	for _, f := range fields {
		set[f] = true
	}
	return set
}

func uintSecToDuration(sec uint) time.Duration {
	const maxSec = 1e9 // 约 31 年，足够覆盖应用配置
	if sec > maxSec {
		sec = maxSec
	}
	return time.Duration(int64(sec)) * time.Second
}
