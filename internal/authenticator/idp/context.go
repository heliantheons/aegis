package idp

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
