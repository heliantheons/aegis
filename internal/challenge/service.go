package challenge

import (
	"context"
	"fmt"
	"slices"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/logger"
)

type challengeAccessController interface {
	ProbeChallenge(ctx context.Context, ch *types.Challenge) (aegisac.Decision, error)
	RecordChallengeFailure(ctx context.Context, ch *types.Challenge) (aegisac.Decision, error)
	ResetChallengeFailure(ctx context.Context, ch *types.Challenge)
}

// Service provides atomic challenge operations.
// Handler is responsible for orchestrating these operations.
type Service struct {
	cache    *cache.Manager
	registry *authenticator.Registry
	ac       challengeAccessController
}

// NewService creates a new Challenge Service.
func NewService(cache *cache.Manager, registry *authenticator.Registry, ac *aegisac.Manager) *Service {
	if ac == nil {
		panic("challenge: accessctl manager is required")
	}
	return &Service{
		cache:    cache,
		registry: registry,
		ac:       ac,
	}
}

// ==================== atomic operations ====================

// Probe 只读评估 Challenge 当前的失败访问控制状态（人机验证 / 锁定）。
func (s *Service) Probe(ctx context.Context, challenge *types.Challenge) (aegisac.Decision, error) {
	return s.ac.ProbeChallenge(ctx, challenge)
}

// RequireCaptcha 为 Challenge 挂载人机验证前置条件。
// 若人机验证通道未注册则返回内部错误（fail-closed），避免静默跳过验证。
func (s *Service) RequireCaptcha(challenge *types.Challenge) error {
	captchaConnection := string(types.ChannelTypeCaptcha)
	a, ok := s.registry.Get(captchaConnection)
	if !ok {
		return errs.Internal(fmt.Errorf("prerequisite authenticator %q is not registered", captchaConnection))
	}
	cfg := a.Prepare()
	if cfg == nil {
		return errs.Internal(fmt.Errorf("prerequisite authenticator %q returned nil config", captchaConnection))
	}
	if challenge.Required == nil {
		challenge.Required = make(types.ChallengeRequired)
	}
	challenge.Required[captchaConnection] = &types.ChallengeRequiredConfig{
		Identifier: cfg.Identifier,
		Strategy:   cfg.Strategy,
	}
	return nil
}

// RecordFailure 记录一次 Challenge 验证失败并评估命中的访问控制动作。
func (s *Service) RecordFailure(ctx context.Context, challenge *types.Challenge) (aegisac.Decision, error) {
	return s.ac.RecordChallengeFailure(ctx, challenge)
}

// ResetFailure 在 Challenge 验证成功后重置失败计数。
func (s *Service) ResetFailure(ctx context.Context, challenge *types.Challenge) {
	s.ac.ResetChallengeFailure(ctx, challenge)
}

func (s *Service) Initiate(ctx context.Context, challenge *types.Challenge) error {
	verifier, err := s.getChallengeVerifier(string(challenge.ChannelType))
	if err != nil {
		return err
	}
	return verifier.Initiate(ctx, challenge)
}

// Verify verifies Challenge proof (prerequisite or main proof)
// For prerequisite: pass req.Type (e.g., "captcha") and req.Strategy
// For main proof: pass challenge.ChannelType as verifier key
func (s *Service) Verify(ctx context.Context, challenge *types.Challenge, req *VerifyRequest) (bool, error) {
	verifierKey := req.Type
	isPrerequisite := challenge.Required.Contains(req.Type)

	if isPrerequisite {
		if err := s.validatePrerequisiteStrategy(challenge, req); err != nil {
			return false, err
		}
	} else {
		verifierKey = string(challenge.ChannelType)
	}

	proof, err := stringProof(req.Proof)
	if err != nil {
		return false, err
	}

	verifier, err := s.getChallengeVerifier(verifierKey)
	if err != nil {
		return false, err
	}

	ok, err := verifier.Verify(ctx, challenge, proof)
	if err != nil {
		logger.Warnf("[Challenge] verification failed for %s: %v", verifierKey, err)
		return false, err
	}

	if ok && isPrerequisite {
		challenge.Required[req.Type].Verified = true
	}

	return ok, nil
}

// CanExchange reports whether the given channelType supports the Exchanger interface
func (s *Service) CanExchange(channelType string) bool {
	_, err := s.getExchanger(channelType)
	return err == nil
}

// Exchange executes the exchange flow (one-step: code → principal)
func (s *Service) Exchange(ctx context.Context, channelType, code string) (principal string, err error) {
	exchanger, err := s.getExchanger(channelType)
	if err != nil {
		return "", err
	}
	return exchanger.Exchange(ctx, code)
}

// Save persists the Challenge to cache
func (s *Service) Save(ctx context.Context, challenge *types.Challenge) error {
	if err := s.cache.SaveChallenge(ctx, challenge); err != nil {
		return fmt.Errorf("save challenge: %w", err)
	}
	return nil
}

// Delete removes the Challenge from cache
func (s *Service) Delete(ctx context.Context, challengeID string) error {
	if err := s.cache.DeleteChallenge(ctx, challengeID); err != nil {
		logger.Warnf("[Challenge] delete challenge failed: %v", err)
		return err
	}
	return nil
}

// ==================== query ====================

// GetAndValidate retrieves a Challenge by ID and validates it
func (s *Service) GetAndValidate(ctx context.Context, challengeID string) (*types.Challenge, error) {
	ch, err := s.cache.GetChallenge(ctx, challengeID)
	if err != nil {
		logger.Warnf("[Challenge] 获取 challenge 失败: %v", err)
		return nil, autherrors.NewChallengeExpired("challenge not found or expired")
	}
	if ch.IsExpired() {
		logger.Warnf("[Challenge] challenge 过期: %v", ch)
		return nil, autherrors.NewChallengeExpired("challenge expired")
	}
	return ch, nil
}

// GetServiceChallengeSetting 获取服务的 Challenge 配置。
func (s *Service) GetServiceChallengeSetting(ctx context.Context, serviceID, challengeType string) (*models.ServiceChallengeSetting, error) {
	return s.cache.GetServiceChallengeSetting(ctx, serviceID, challengeType)
}

// ==================== internal helpers ====================

// getChallengeVerifier resolves a ChallengeVerifier from the Registry
func (s *Service) getChallengeVerifier(connection string) (authenticator.ChallengeVerifier, error) {
	a, ok := s.registry.Get(connection)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("unsupported connection: %s", connection)
	}
	verifier, ok := a.(authenticator.ChallengeVerifier)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("connection %s does not support challenge verification", connection)
	}
	return verifier, nil
}

// getExchanger resolves an Exchanger from the Registry
func (s *Service) getExchanger(channelType string) (authenticator.Exchanger, error) {
	a, ok := s.registry.Get(channelType)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("unsupported channel type: %s", channelType)
	}
	exchanger, ok := a.(authenticator.Exchanger)
	if !ok {
		return nil, autherrors.NewInvalidRequestf("channel type %s does not support exchange", channelType)
	}
	return exchanger, nil
}

func (s *Service) validatePrerequisiteStrategy(challenge *types.Challenge, req *VerifyRequest) error {
	if reqCfg, ok := challenge.Required[req.Type]; ok && len(reqCfg.Strategy) > 0 {
		if req.Strategy == "" {
			return autherrors.NewInvalidRequest("strategy is required for prerequisite verification")
		}
		if !slices.Contains(reqCfg.Strategy, req.Strategy) {
			return autherrors.NewInvalidRequestf("unsupported strategy: %s", req.Strategy)
		}
	}
	if req.Strategy != "" {
		challenge.SetData("strategy", req.Strategy)
	}
	return nil
}

// ==================== helpers ====================

// stringProof extracts a string proof from the generic Proof field
func stringProof(proof any) (string, error) {
	str, ok := proof.(string)
	if !ok {
		return "", autherrors.NewInvalidRequest("proof must be a string")
	}
	if str == "" {
		return "", autherrors.NewInvalidRequest("proof must not be empty")
	}
	return str, nil
}
