// Package staff provides the B-end staff OPAQUE password login IDP.
package staff

import (
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authenticator/idp/password"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/rpc/hermes"
)

var _ idp.Provider = (*Provider)(nil)

// Provider B 端平台人员 OPAQUE 密码认证 Provider。
type Provider struct {
	*password.Provider
}

// NewProvider 创建 B 端平台人员 OPAQUE 密码认证 Provider。
func NewProvider(hermesClient *hermes.Client, opaqueSvc *opaque.Service, ac *aegisac.Manager) *Provider {
	return &Provider{
		Provider: password.NewProvider(idp.TypeStaff, hermesClient, opaqueSvc, ac),
	}
}
