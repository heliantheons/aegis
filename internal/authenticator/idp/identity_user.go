package idp

import (
	"context"
	"errors"

	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
)

var errIdentityUserNotFound = errors.New("user not found")

// ResolveUserIdentity 仅在未找到身份时尝试其他标识；上游故障不降级为不存在。
func ResolveUserIdentity(ctx context.Context, client *hermes.Client, idpType, principal string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	resolvers := []func(context.Context, *hermes.Client, string, string) (*models.UserWithDecrypted, *models.UserIdentity, error){
		resolveByIdentityTag, resolveByOpenID,
	}
	if isEmailPrincipal(principal) {
		resolvers = append(resolvers, resolveByEmail)
	}
	if isPhonePrincipal(principal) {
		resolvers = append(resolvers, resolveByPhone)
	}
	for _, resolve := range resolvers {
		user, identity, err := resolve(ctx, client, idpType, principal)
		if err == nil {
			return user, identity, nil
		}
		if !errors.Is(err, errIdentityUserNotFound) && !errs.IsKind(err, errs.KindNotFound) {
			return nil, nil, err
		}
	}
	return nil, nil, errs.NotFound("user not found")
}

func resolveByIdentityTag(ctx context.Context, client *hermes.Client, idpType, principal string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	identities, err := client.ListIdentitiesByIdentity(ctx, "", idpType, principal)
	if err != nil {
		return nil, nil, err
	}
	identity := identities.FindByIDP(idpType)
	if identity == nil {
		return nil, nil, errIdentityUserNotFound
	}
	user, err := client.GetUserByOpenID(ctx, identity.UID)
	if err != nil {
		return nil, nil, err
	}
	return user, identity, nil
}

func resolveByOpenID(ctx context.Context, client *hermes.Client, idpType, openid string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	user, err := client.GetUserByOpenID(ctx, openid)
	if err != nil {
		return nil, nil, err
	}
	identity, err := getUserIdentity(ctx, client, user.OpenID, idpType)
	if err != nil {
		return nil, nil, err
	}
	return user, identity, nil
}

func resolveByEmail(ctx context.Context, client *hermes.Client, idpType, email string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	user, err := client.GetUserByEmail(ctx, email)
	if err != nil {
		return nil, nil, err
	}
	identity, err := getUserIdentity(ctx, client, user.OpenID, idpType)
	if err != nil {
		return nil, nil, err
	}
	return user, identity, nil
}

func resolveByPhone(ctx context.Context, client *hermes.Client, idpType, phone string) (*models.UserWithDecrypted, *models.UserIdentity, error) {
	user, err := client.GetUserByPhone(ctx, phone)
	if err != nil {
		return nil, nil, err
	}
	identity, err := getUserIdentity(ctx, client, user.OpenID, idpType)
	if err != nil {
		return nil, nil, err
	}
	return user, identity, nil
}

func getUserIdentity(ctx context.Context, client *hermes.Client, openid, idpType string) (*models.UserIdentity, error) {
	identities, err := client.ListUserIdentities(ctx, openid)
	if err != nil {
		return nil, err
	}
	identity := identities.FindByIDP(idpType)
	if identity == nil {
		return nil, errIdentityUserNotFound
	}
	return identity, nil
}

func isEmailPrincipal(s string) bool {
	for _, c := range s {
		if c == '@' {
			return true
		}
	}
	return false
}

func isPhonePrincipal(s string) bool {
	if len(s) < 10 || len(s) > 15 {
		return false
	}
	for i, c := range s {
		if c >= '0' && c <= '9' {
			continue
		}
		if c == '+' && i == 0 {
			continue
		}
		return false
	}
	return true
}
