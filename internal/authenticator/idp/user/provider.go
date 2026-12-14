// Package user provides the C-end user OPAQUE password login IDP.
package user

import (
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authenticator/idp/password"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/rpc/hermes"
)

var _ idp.Provider = (*Provider)(nil)

// Provider C 端用户 OPAQUE 密码认证 Provider。
type Provider struct {
	*password.Provider
}

// NewProvider 创建 C 端用户 OPAQUE 密码认证 Provider。
func NewProvider(hermesClient *hermes.Client, opaqueSvc *opaque.Service) *Provider {
	return &Provider{
		Provider: password.NewProvider(idp.TypeUser, hermesClient, opaqueSvc),
	}
}
