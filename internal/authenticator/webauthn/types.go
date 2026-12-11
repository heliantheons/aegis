package webauthn

import "github.com/go-webauthn/webauthn/protocol"

// RegistrationOptions 注册初始化响应
type RegistrationOptions struct {
	Options    *protocol.CredentialCreation `json:"options"`
	CeremonyID string                       `json:"challenge_id"`
}
