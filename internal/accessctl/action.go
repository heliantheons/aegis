// Package accessctl 实现 Aegis 领域层的统一访问控制管理。
//
// 本包基于 common/accessctl 泛型位标志管理器，定义 Aegis 专属控制动作（Captcha、RateLimited），
// 收敛登录与 Challenge 的所有频率限流、失败计数与动态人机验证决策。
package accessctl

import (
	"errors"

	commonac "github.com/heliantheons/common/accessctl"
)

// Action 是 Aegis 访问控制的位标志动作类型，各位按 1<<iota 并列定义并支持按位 | 聚合。
type Action uint8

// Allowed 表示未命中任何控制动作，直接放行。
const Allowed Action = 0

const (
	// Captcha 表示需要先完成人机验证前置条件。
	Captcha Action = 1 << iota // 1
	// RateLimited 表示已触发频率限流或失败锁定，应拒绝请求并返回 429。
	RateLimited // 2
)

// Decision 是 Aegis 访问控制评估的聚合决策结果。
type Decision = commonac.Decision[Action]

// ErrCaptchaRequired 表示当前认证请求需要先完成人机验证前置条件。
var ErrCaptchaRequired = errors.New("captcha verification required")
