package authenticate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/logger"
)

type loginAccessController interface {
	ProbeLogin(ctx context.Context, flow *types.AuthFlow, principal string) (aegisac.Decision, error)
	ProbeLoginInit(ctx context.Context, flow *types.AuthFlow, principal string) (aegisac.Decision, error)
	RecordLoginFailure(ctx context.Context, flow *types.AuthFlow, principal string) (aegisac.Decision, error)
	ResetLoginFailure(ctx context.Context, flow *types.AuthFlow, principal string)
}

// Service 编排认证流程，并将限流与动态人机验证策略委托给领域访问控制管理器。
type Service struct {
	cache *cache.Manager
	ac    loginAccessController
}

// NewService 创建认证编排服务。
func NewService(cache *cache.Manager, ac *aegisac.Manager) *Service {
	if ac == nil {
		panic("authenticate: accessctl manager is required")
	}
	return &Service{cache: cache, ac: ac}
}

// ==================== AuthFlow 管理 ====================

// GetAndValidateFlow 获取并验证 AuthFlow
// 错误信息存储在返回的 flow.Error 中
// 验证成功后会更新内存中的过期时间（需要调用方调用 SaveFlow 持久化）
func (s *Service) GetAndValidateFlow(ctx context.Context, flowID string) *types.AuthFlow {
	flow, err := s.GetFlow(ctx, flowID)
	if err != nil {
		logger.Warnf("[Authenticate] 获取 Flow 失败 - FlowID: %s, Error: %v", flowID, err)
		// 创建空 flow 来存储错误
		flow = &types.AuthFlow{ID: flowID}
		flow.Fail(autherrors.NewFlowNotFound("session not found"))
		return flow
	}

	// 检查最大生命周期（绝对过期，不可续期）
	if flow.IsMaxExpired() {
		logger.Warnf("[Authenticate] Flow 已超过最大生命周期 - FlowID: %s, MaxExpiresAt: %v", flowID, flow.MaxExpiresAt)
		flow.Fail(autherrors.NewFlowExpired("session expired"))
		return flow
	}

	if flow.IsExpired() {
		logger.Warnf("[Authenticate] Flow 已过期 - FlowID: %s, ExpiredAt: %v", flowID, flow.ExpiresAt)
		flow.Fail(autherrors.NewFlowExpired("session expired"))
		return flow
	}

	// 验证成功，更新内存中的过期时间（滑动窗口续期，受 MaxExpiresAt 限制）
	// 注意：需要调用方调用 SaveFlow 持久化
	s.RenewFlow(flow)

	return flow
}

// RenewFlow 续期 AuthFlow（仅更新内存，需调用 SaveFlow 持久化）
func (s *Service) RenewFlow(flow *types.AuthFlow) {
	ttl := time.Duration(config.GetCookieMaxAge()) * time.Second
	flow.Renew(ttl)
}

// GetFlow 获取 AuthFlow
func (s *Service) GetFlow(ctx context.Context, flowID string) (*types.AuthFlow, error) {
	data, err := s.cache.GetAuthFlow(ctx, flowID)
	if err != nil {
		logger.Debugf("[Authenticate] 从缓存获取 Flow 失败 - FlowID: %s, Error: %v", flowID, err)
		return nil, autherrors.NewFlowNotFound("session not found")
	}

	var flow types.AuthFlow
	if err := json.Unmarshal(data, &flow); err != nil {
		logger.Errorf("[Authenticate] 反序列化 Flow 失败 - FlowID: %s, Error: %v", flowID, err)
		return nil, fmt.Errorf("unmarshal flow: %w", err)
	}
	if flow.ID == "" || flow.Request == nil {
		logger.Errorf("[Authenticate] Flow 数据不完整 - FlowID: %s", flowID)
		return nil, errors.New("incomplete auth flow")
	}

	return &flow, nil
}

// SaveFlow 保存 AuthFlow
func (s *Service) SaveFlow(ctx context.Context, flow *types.AuthFlow) error {
	data, err := json.Marshal(flow)
	if err != nil {
		return fmt.Errorf("marshal flow: %w", err)
	}

	return s.cache.SaveAuthFlow(ctx, flow.ID, data)
}

// ==================== 认证 ====================

// Initiate 调度当前连接对应的 IDP Provider 初始化前置交互。
// 调用方需先经会话边界加载有效 flow，并设置当前 Connection 与可选 Strategy（types.ExtraKeyStrategy）。
// 若连接配置了 strategy 列表则先校验 strategy 合法性；若 params 中携带非空 principal 则先执行登录初始化访问控制预检。
func (s *Service) Initiate(ctx context.Context, flow *types.AuthFlow, params jsontext.Value) (*idp.InitiateResponse, error) {
	auth, ok := authenticator.GlobalRegistry().Get(flow.Connection)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("connection %s is not configured", flow.Connection)
	}
	idpAuth, ok := auth.(*IDPAuthenticator)
	if !ok || !idpAuth.CanInitiate() {
		return nil, autherrors.NewInvalidRequestf("connection %s does not support initiate", flow.Connection)
	}
	if err := validateStrategy(flow, idpAuth); err != nil {
		return nil, err
	}
	if principal := extractInitiatePrincipal(params); principal != "" {
		if err := s.checkLoginInitProbe(ctx, flow, principal); err != nil {
			return nil, err
		}
	}
	return idpAuth.Initiate(ctx, flow, params)
}

// Authenticate 执行认证。
// 调用方需先完成 flow.SetConnection 设置当前 Connection。
// params 约定顺序：proof, principal, strategy；remoteIP 通过 context 传递（helpers.WithRemoteIP）。
//
// 访问控制规则：
//   - 认证前预检账号失败状态（锁定返回 429，未完成人机验证返回 ErrCaptchaRequired）
//   - 仅在凭证失败后计数；达人机验证阈值时挂载 captcha 前置并返回 ErrCaptchaRequired，达锁定阈值返回 429
//   - 认证成功后重置该账号的失败计数
func (s *Service) Authenticate(ctx context.Context, flow *types.AuthFlow, params ...any) (bool, error) {
	if !flow.CanAuthenticate() {
		return false, autherrors.NewFlowInvalid("flow state does not allow authentication")
	}

	auth, ok := authenticator.GlobalRegistry().Get(flow.Connection)
	if !ok {
		return false, autherrors.NewInvalidRequestf("unsupported connection: %s", flow.Connection)
	}
	if err := validateStrategy(flow, auth); err != nil {
		return false, err
	}

	principal := extractStringParam(params, 1)
	trackLoginAC := auth.ConnectionType() == types.ConnTypeIDP && strings.TrimSpace(principal) != ""
	if trackLoginAC {
		if err := s.checkLoginProbe(ctx, flow, principal); err != nil {
			return false, err
		}
	}

	success, err := auth.Authenticate(ctx, flow, params...)
	if err != nil && !isCredentialFailure(err) {
		return false, err
	}
	if success && err == nil {
		if trackLoginAC {
			s.ac.ResetLoginFailure(ctx, flow, principal)
		}
		logger.Infof("[Authenticate] 认证成功 - FlowID: %s, Connection: %s", flow.ID, flow.Connection)
		return true, nil
	}
	if trackLoginAC {
		if acErr := s.handleLoginFailure(ctx, flow, principal); acErr != nil {
			return false, acErr
		}
	}
	return false, err
}

// ==================== 辅助方法 ====================

// SetConnections 根据应用 IDP 配置构建 ConnectionMap
// 包含 IDP + 被引用的 Required/Delegated connections，确保 Login 时能追踪所有验证状态
// 合并 Authenticator.Prepare() 基础配置与应用级配置（strategy, delegate, require）
func (s *Service) SetConnections(idpConfigs []*models.ApplicationIDPConfig) map[string]*types.ConnectionConfig {
	result := make(map[string]*types.ConnectionConfig, len(idpConfigs))
	referencedSet := make(map[string]bool)

	for _, idpCfg := range idpConfigs {
		cfg := s.buildConnectionConfig(idpCfg)
		if cfg == nil {
			continue
		}
		result[idpCfg.Type] = cfg
		collectReferences(cfg, referencedSet)
	}

	// 若已注册全局人机验证通道，始终纳入 ConnectionMap，供动态访问控制按需下发 actions=captcha 时使用
	// （未加入具体 IDP 的 Require 前不会强制触发前置验证）。
	if authenticator.GlobalRegistry().Has(types.ConnCaptcha) {
		referencedSet[types.ConnCaptcha] = true
	}

	// 将被引用的 Required/Delegated connections 也加入 ConnectionMap
	s.addReferencedConnections(result, referencedSet)
	return result
}

// ConsumeOAuthTransaction 原子消费上游 OAuth 交易状态。
func (s *Service) ConsumeOAuthTransaction(ctx context.Context, state string) (*idp.OAuthTransaction, error) {
	return s.cache.ConsumeOAuthTransaction(ctx, state)
}

func (s *Service) checkLoginInitProbe(ctx context.Context, flow *types.AuthFlow, principal string) error {
	decision, err := s.ac.ProbeLoginInit(ctx, flow, principal)
	if err != nil {
		return err
	}
	return s.applyLoginDecision(flow, decision)
}

func (s *Service) checkLoginProbe(ctx context.Context, flow *types.AuthFlow, principal string) error {
	decision, err := s.ac.ProbeLogin(ctx, flow, principal)
	if err != nil {
		return err
	}
	return s.applyLoginDecision(flow, decision)
}

func (s *Service) handleLoginFailure(ctx context.Context, flow *types.AuthFlow, principal string) error {
	decision, err := s.ac.RecordLoginFailure(ctx, flow, principal)
	if err != nil {
		return err
	}
	return s.applyLoginDecision(flow, decision)
}

func (s *Service) applyLoginDecision(flow *types.AuthFlow, decision aegisac.Decision) error {
	if decision.Has(aegisac.RateLimited) {
		return autherrors.NewTooManyRequests(decision.RetryAfter)
	}
	if decision.Has(aegisac.Captcha) && requireCaptchaOnFlow(flow) {
		return aegisac.ErrCaptchaRequired
	}
	return nil
}

// buildConnectionConfig 构建单个 IDP 的 ConnectionConfig（合并应用级配置）
func (s *Service) buildConnectionConfig(idpCfg *models.ApplicationIDPConfig) *types.ConnectionConfig {
	auth, ok := authenticator.GlobalRegistry().Get(idpCfg.Type)
	if !ok {
		return nil
	}
	cfg := auth.Prepare()
	if cfg == nil {
		return nil
	}
	if list := idpCfg.GetStrategyList(); len(list) > 0 {
		cfg.Strategy = list
	}
	if list := idpCfg.GetDelegateList(); len(list) > 0 {
		cfg.Delegate = list
	}
	if list := idpCfg.GetRequireList(); len(list) > 0 {
		cfg.Require = list
	}
	return cfg
}

// addReferencedConnections 将被引用但尚未在 result 中的 connections 加入 ConnectionMap
func (s *Service) addReferencedConnections(result map[string]*types.ConnectionConfig, referencedSet map[string]bool) {
	for conn := range referencedSet {
		if _, exists := result[conn]; exists {
			continue
		}
		if auth, ok := authenticator.GlobalRegistry().Get(conn); ok {
			if cfg := auth.Prepare(); cfg != nil {
				result[conn] = cfg
			}
		}
	}
}

// requireCaptchaOnFlow 为当前连接动态挂载（或重置）人机验证前置条件。
// 返回 false 表示当前连接不走 strategy/require 流程，无法通过 actions=captcha 引导前端。
func requireCaptchaOnFlow(flow *types.AuthFlow) bool {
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

// validateStrategy 依据 flow.ConnectionMap 与 Provider 声明校验当前请求的 strategy 是否允许使用。
func validateStrategy(flow *types.AuthFlow, auth authenticator.Authenticator) error {
	idpAuth, ok := auth.(*IDPAuthenticator)
	if !ok {
		return nil
	}
	strategy := flow.GetExtra(types.ExtraKeyStrategy)
	cfg := flow.GetCurrentConnConfig()
	if supported := idpAuth.SupportedStrategies(); len(supported) > 0 {
		if !slices.Contains(supported, strategy) {
			return autherrors.NewInvalidRequestf("strategy %q is not supported for connection %s", strategy, flow.Connection)
		}
		if cfg == nil || !cfg.ContainsStrategy(strategy) {
			return autherrors.NewInvalidRequestf("strategy %q is not enabled for connection %s", strategy, flow.Connection)
		}
		return nil
	}
	if cfg != nil && len(cfg.Strategy) > 0 && !cfg.ContainsStrategy(strategy) {
		return autherrors.NewInvalidRequestf("strategy %q is not enabled for connection %s", strategy, flow.Connection)
	}
	return nil
}

func isCredentialFailure(err error) bool {
	return autherrors.Is(err, autherrors.CodeInvalidCredentials) || autherrors.Is(err, autherrors.CodeInvalidToken)
}

// extractInitiatePrincipal 从初始化 params JSON 中提取可选的 principal 字段。
func extractInitiatePrincipal(rawParams jsontext.Value) string {
	if len(rawParams) == 0 {
		return ""
	}
	var payload struct {
		Principal string `json:"principal"`
	}
	if err := json.Unmarshal(rawParams, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Principal)
}

// extractStringParam 安全地从 params 切片中提取 string 类型参数
func extractStringParam(params []any, index int) string {
	if index >= len(params) {
		return ""
	}
	if s, ok := params[index].(string); ok {
		return s
	}
	return ""
}

// collectReferences 收集 cfg 中被引用的 require/delegate connection 名称
func collectReferences(cfg *types.ConnectionConfig, set map[string]bool) {
	for _, r := range cfg.Require {
		set[r] = true
	}
	for _, d := range cfg.Delegate {
		set[d] = true
	}
}
