package idp

import (
	"errors"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/heliantheons/aegis/internal/types"
)

// InitiateContext 携带 IDP 初始化所需的受信任流程上下文与请求参数。
type InitiateContext struct {
	Flow   *types.AuthFlow
	Params jsontext.Value
}

// DecodeParams 将 Provider 特定的初始化参数解码到 dst。
func (c *InitiateContext) DecodeParams(dst any) error {
	if c == nil || len(c.Params) == 0 {
		return errors.New("initiate params are required")
	}
	return json.Unmarshal(c.Params, dst)
}

// LoginContext 携带登录认证时由 IDPAuthenticator 注入的受信任流程信息。
type LoginContext struct {
	FlowID    string
	Principal string
	Strategy  string
}

// LoginContextFromParams 从 Provider.Login 的附加参数中提取 LoginContext。
func LoginContextFromParams(params []any) *LoginContext {
	for i := len(params) - 1; i >= 0; i-- {
		if ctx, ok := params[i].(*LoginContext); ok {
			return ctx
		}
	}
	return &LoginContext{}
}
