package accessctl

import (
	"slices"

	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/types"
)

// RequireCaptchaOnFlow 为当前连接动态挂载（或重置）人机验证前置条件。
// 返回 false 表示当前连接不走 strategy/require 流程，无法通过 actions=captcha 引导前端。
func RequireCaptchaOnFlow(flow *types.AuthFlow) bool {
	connCfg := flow.GetCurrentConnConfig()
	if connCfg == nil || !connCfg.ContainsStrategy(flow.GetExtra(types.ExtraKeyStrategy)) {
		return false
	}
	if !slices.Contains(connCfg.Require, types.ConnCaptcha) {
		connCfg.Require = append(connCfg.Require, types.ConnCaptcha)
	}
	if flow.ConnectionMap == nil {
		flow.ConnectionMap = make(map[string]*types.ConnectionConfig)
	}
	if captchaCfg, ok := flow.ConnectionMap[types.ConnCaptcha]; ok && captchaCfg != nil {
		captchaCfg.Verified = false
		return true
	}
	if reg := authenticator.GlobalRegistry(); reg != nil {
		if auth, ok := reg.Get(types.ConnCaptcha); ok {
			if cfg := auth.Prepare(); cfg != nil {
				cfg.Verified = false
				flow.ConnectionMap[types.ConnCaptcha] = cfg
				return true
			}
		}
	}
	flow.ConnectionMap[types.ConnCaptcha] = &types.ConnectionConfig{
		Type:       types.ConnTypeVChan,
		Connection: types.ConnCaptcha,
		Verified:   false,
	}
	return true
}
