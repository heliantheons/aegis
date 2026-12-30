package user

import (
	"context"
	"net/mail"
	"strings"

	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/errs"
)

// NormalizePrincipal 只去掉首尾空白，保留 Hermes 匹配账号所用的大小写。
func NormalizePrincipal(principal string) string {
	return strings.TrimSpace(principal)
}

// ResolveByPrincipal 按 OpenID / 邮箱 / 手机号依次解析用户。
// 仅在未找到用户（errs.KindNotFound）时回退尝试下一种标识；上游故障不降级为不存在。
func (s *Service) ResolveByPrincipal(ctx context.Context, principal string) (*models.UserWithDecrypted, error) {
	principal = NormalizePrincipal(principal)
	if principal == "" {
		return nil, errs.NotFound("user not found")
	}

	lookups := []func(context.Context, string) (*models.UserWithDecrypted, error){
		s.hermes.GetUserByOpenID,
	}
	if isEmailPrincipal(principal) {
		lookups = append(lookups, s.hermes.GetUserByEmail)
	}
	if isPhonePrincipal(principal) {
		lookups = append(lookups, s.hermes.GetUserByPhone)
	}

	for _, lookup := range lookups {
		u, err := lookup(ctx, principal)
		if err == nil {
			return u, nil
		}
		if !errs.IsKind(err, errs.KindNotFound) {
			return nil, err
		}
	}
	return nil, errs.NotFound("user not found")
}

// ResolveIdentity 按指定 IDP 身份标识 / OpenID / 邮箱 / 手机号解析用户及其绑定身份。
// 仅在未找到身份或用户时回退尝试其他标识；上游故障不降级为不存在。
func (s *Service) ResolveIdentity(ctx context.Context, idpType, principal string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	principal = NormalizePrincipal(principal)
	if principal == "" {
		return nil, nil, errs.NotFound("user not found")
	}

	if u, identity, err := s.resolveByIdentityTag(ctx, idpType, principal); err == nil {
		return u, identity, nil
	} else if !errs.IsKind(err, errs.KindNotFound) {
		return nil, nil, err
	}

	u, err := s.ResolveByPrincipal(ctx, principal)
	if err != nil {
		return nil, nil, err
	}

	identities, err := s.hermes.ListUserIdentities(ctx, u.OpenID)
	if err != nil {
		return nil, nil, err
	}
	identity := identities.FindByIDP(idpType)
	if identity == nil {
		return nil, nil, errs.NotFound("user not found")
	}
	return u, identity, nil
}

func (s *Service) resolveByIdentityTag(ctx context.Context, idpType, principal string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	identities, err := s.hermes.ListIdentitiesByIdentity(ctx, "", idpType, principal)
	if err != nil {
		return nil, nil, err
	}
	identity := identities.FindByIDP(idpType)
	if identity == nil {
		return nil, nil, errs.NotFound("user not found")
	}
	u, err := s.hermes.GetUserByOpenID(ctx, identity.UID)
	if err != nil {
		return nil, nil, err
	}
	return u, identity, nil
}

// ParseEmail 校验并返回规范化（去首尾空白、保留大小写）的纯邮箱地址。
func ParseEmail(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", false
	}
	return addr.Address, true
}

// IsValidPhone 校验是否为合法手机号（可选前缀 +，7~15 位纯数字）。
func IsValidPhone(raw string) bool {
	digits := strings.TrimPrefix(strings.TrimSpace(raw), "+")
	if len(digits) < 7 || len(digits) > 15 {
		return false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isEmailPrincipal(s string) bool {
	_, ok := ParseEmail(s)
	return ok
}

func isPhonePrincipal(s string) bool {
	if len(s) < 10 || len(s) > 15 {
		return false
	}
	return IsValidPhone(s)
}
