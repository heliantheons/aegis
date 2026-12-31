package profile

import (
	"bytes"
	"context"
	"encoding/base64"
	stderrors "errors"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/heliantheons/aegis-go/guard"
	"github.com/heliantheons/aegis-go/utilities/client"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/errors"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/mfa"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/patch"
)

const (
	ChallengeTypeStaffReset = "staff:reset"
	ChallengeTypeStaffEmail = "staff:email"
	ChallengeTypeUserReset  = "user:reset"
	ChallengeTypeUserEmail  = "user:email"
	ChallengeTypeUserPhone  = "user:phone"
	ChallengeTypeMFAVerify  = "mfa:verify"
)

// TokenVerifier 验证 challenge_token（含 Redis 一次性 jti 消费）与可选的用户访问令牌。
type TokenVerifier interface {
	Verify(ctx context.Context, tokenString string) (tokendef.Token, error)
}

// PasswordService 封装 OPAQUE 无明文密码注册与状态查询能力。
type PasswordService interface {
	BeginRegistration(ctx context.Context, openid, registrationRequestB64 string) (uid, registrationResponseB64 string, err error)
	FinishRegistration(ctx context.Context, uid, registrationRecordB64 string) (openid string, err error)
	HasPassword(ctx context.Context, openid string) (bool, error)
}

// UserCacheInvalidator 重置/修改密码后清除本地用户缓存。
type UserCacheInvalidator interface {
	InvalidateUser(ctx context.Context, openid string)
}

type Handler struct {
	hermes        *hermes.Client
	mfaSvc        *mfa.Service
	passwordSvc   PasswordService
	tokenVerifier TokenVerifier
	userCache     UserCacheInvalidator
	audience      string
}

func NewHandler(
	hermesClient *hermes.Client,
	mfaSvc *mfa.Service,
	passwordSvc PasswordService,
	tokenVerifier TokenVerifier,
	userCache UserCacheInvalidator,
	audience string,
) *Handler {
	if audience == "" {
		audience = "iris"
	}
	return &Handler{
		hermes:        hermesClient,
		mfaSvc:        mfaSvc,
		passwordSvc:   passwordSvc,
		tokenVerifier: tokenVerifier,
		userCache:     userCache,
		audience:      audience,
	}
}

type ProfileResponse struct {
	OpenID        string  `json:"id"`
	Nickname      *string `json:"nickname,omitempty"`
	Picture       *string `json:"picture,omitempty"`
	Email         *string `json:"email,omitempty"`
	EmailVerified bool    `json:"email_verified"`
	Phone         string  `json:"phone,omitempty"`
	HasPassword   bool    `json:"has_password"`
}

func (h *Handler) GetProfile(c *gin.Context) {
	ctx := c.Request.Context()
	openid := guard.OpenID(ctx)
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	user, err := h.hermes.GetUserByOpenID(ctx, openid)
	if err != nil {
		h.writeError(c, err)
		return
	}

	hasPassword, err := h.passwordSvc.HasPassword(ctx, openid)
	if err != nil {
		h.writeError(c, err)
		return
	}

	c.JSON(http.StatusOK, &ProfileResponse{
		OpenID:        openid,
		Nickname:      user.Nickname,
		Picture:       user.Picture,
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
		Phone:         user.Phone,
		HasPassword:   hasPassword,
	})
}

type UpdateProfileRequest struct {
	Nickname patch.Optional[string] `json:"nickname,omitempty"`
	Picture  patch.Optional[string] `json:"picture,omitempty"`
}

func (h *Handler) UpdateProfile(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	var req UpdateProfileRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	ctx := c.Request.Context()

	updates := patch.Collect(
		patch.Field("nickname", req.Nickname),
		patch.Field("picture", req.Picture),
	)

	if len(updates) == 0 {
		h.writeError(c, errors.NewInvalidRequest("no fields to update"))
		return
	}

	if err := h.hermes.PatchUser(ctx, openid, updates); err != nil {
		h.writeError(c, err)
		return
	}

	h.invalidateUserCache(ctx, openid)
	h.GetProfile(c)
}

// UpdateEmail PUT /api/email
// 校验并一次性消费 X-Challenge-Token（type∈{staff:email, user:email}, chn∈ChannelsEmail），将凭证证明的邮箱写入当前用户并标记 email_verified=true。
func (h *Handler) UpdateEmail(c *gin.Context) {
	ctx := c.Request.Context()
	openid := guard.OpenID(ctx)
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	challengeToken := strings.TrimSpace(c.GetHeader(client.ChallengeTokenHeader))
	if challengeToken == "" {
		h.writeError(c, errors.NewInvalidRequest("X-Challenge-Token header is required"))
		return
	}

	ct, err := h.verifyChallenge(ctx, challengeToken, []string{ChallengeTypeStaffEmail, ChallengeTypeUserEmail}, tokendef.ChannelsEmail...)
	if err != nil {
		h.writeError(c, err)
		return
	}

	email, ok := normalizeVerifiedEmail(ct.Subject())
	if !ok {
		h.writeError(c, errors.NewChallengeExpired("challenge token subject is not a valid email"))
		return
	}

	if err := h.hermes.PatchUser(ctx, openid, map[string]any{"email": email, "email_verified": true}); err != nil {
		if errs.IsKind(err, errs.KindConflict) {
			h.writeError(c, errs.Conflict("email is already bound to another account"))
			return
		}
		h.writeError(c, err)
		return
	}

	h.invalidateUserCache(ctx, openid)
	h.GetProfile(c)
}

// UpdatePhone PUT /api/phone
// 校验并一次性消费 X-Challenge-Token（type=user:phone, chn∈ChannelsMobile），将凭证证明的手机号写入当前用户。
func (h *Handler) UpdatePhone(c *gin.Context) {
	ctx := c.Request.Context()
	openid := guard.OpenID(ctx)
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	challengeToken := strings.TrimSpace(c.GetHeader(client.ChallengeTokenHeader))
	if challengeToken == "" {
		h.writeError(c, errors.NewInvalidRequest("X-Challenge-Token header is required"))
		return
	}

	ct, err := h.verifyChallenge(ctx, challengeToken, []string{ChallengeTypeUserPhone}, tokendef.ChannelsMobile...)
	if err != nil {
		h.writeError(c, err)
		return
	}

	phone, ok := normalizeVerifiedPhone(ct.Subject())
	if !ok {
		h.writeError(c, errors.NewChallengeExpired("challenge token subject is not a valid phone number"))
		return
	}

	if err := h.hermes.PatchUser(ctx, openid, map[string]any{"phone": phone}); err != nil {
		if errs.IsKind(err, errs.KindConflict) {
			h.writeError(c, errs.Conflict("phone is already bound to another account"))
			return
		}
		h.writeError(c, err)
		return
	}

	h.invalidateUserCache(ctx, openid)
	h.GetProfile(c)
}

// DeletePhone DELETE /api/phone
// 解绑当前用户的手机号。
func (h *Handler) DeletePhone(c *gin.Context) {
	ctx := c.Request.Context()
	openid := guard.OpenID(ctx)
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	if err := h.hermes.PatchUser(ctx, openid, map[string]any{"phone": ""}); err != nil {
		h.writeError(c, err)
		return
	}

	h.invalidateUserCache(ctx, openid)
	h.GetProfile(c)
}

type IdentityResponse struct {
	IDP       string `json:"idp"`
	CreatedAt string `json:"created_at"`
}

func (h *Handler) ListIdentities(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	identities, err := h.hermes.ListUserIdentities(c.Request.Context(), openid)
	if err != nil {
		h.writeError(c, err)
		return
	}

	resp := make([]IdentityResponse, 0, len(identities))
	for _, id := range identities {
		if id.IDP == idp.TypeGlobal {
			continue
		}
		resp = append(resp, IdentityResponse{
			IDP:       id.IDP,
			CreatedAt: id.CreatedAt.Format("2006-01-02T15:04:05Z"),
		})
	}

	c.JSON(http.StatusOK, gin.H{"identities": resp})
}

func (h *Handler) BindIdentity(c *gin.Context) {
	if guard.OpenID(c.Request.Context()) == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}
	h.writeError(c, errs.Internal(stderrors.New("not implemented")))
}

func (h *Handler) UnbindIdentity(c *gin.Context) {
	if guard.OpenID(c.Request.Context()) == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}
	h.writeError(c, errs.Internal(stderrors.New("not implemented")))
}

func (h *Handler) GetMFAStatus(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	ctx := c.Request.Context()
	status, err := h.mfaSvc.Status(ctx, openid)
	if err != nil {
		h.writeError(c, err)
		return
	}

	summaries, err := h.mfaSvc.ListCredentials(ctx, openid)
	if err != nil {
		h.writeError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":      status,
		"credentials": summaries,
	})
}

type SetupMFARequest struct {
	Type    string `json:"type" binding:"required,oneof=totp webauthn passkey"`
	AppName string `json:"app_name,omitempty"`
}

func (h *Handler) SetupMFA(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	var req SetupMFARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	ctx := c.Request.Context()

	switch models.CredentialType(req.Type) {
	case models.CredentialTypeTOTP:
		resp, err := h.mfaSvc.CreateTOTPEnrollment(ctx, openid, req.AppName)
		if err != nil {
			h.writeError(c, errors.NewInvalidRequest(err.Error()))
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"type":        "totp",
			"uid":         resp.UID,
			"secret":      resp.Secret,
			"otpauth_uri": resp.OTPAuthURI,
		})

	case models.CredentialTypeWebAuthn, models.CredentialTypePasskey:
		h.beginWebAuthnRegistration(c, openid, req.Type)

	default:
		h.writeError(c, errors.NewInvalidRequest("unsupported credential type"))
	}
}

type CompleteMFARequest struct {
	Type       string         `json:"type" binding:"required,oneof=totp webauthn passkey"`
	Code       string         `json:"code,omitempty"`
	Credential jsontext.Value `json:"credential,omitempty"`
}

func (h *Handler) CompleteMFA(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	var req CompleteMFARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	ctx := c.Request.Context()
	uid := c.Param("uid")
	if uid == "" {
		h.writeError(c, errors.NewInvalidRequest("uid is required"))
		return
	}

	switch models.CredentialType(req.Type) {
	case models.CredentialTypeTOTP:
		if req.Code == "" {
			h.writeError(c, errors.NewInvalidRequest("code is required"))
			return
		}
		err := h.mfaSvc.ConfirmTOTPEnrollment(ctx, openid, uid, req.Code)
		if err != nil {
			h.writeError(c, errors.NewInvalidRequest(err.Error()))
			return
		}
		c.JSON(http.StatusOK, gin.H{"type": "totp", "success": true})

	case models.CredentialTypeWebAuthn, models.CredentialTypePasskey:
		h.finishWebAuthnRegistration(c, openid, req.Type, uid, req.Credential)

	default:
		h.writeError(c, errors.NewInvalidRequest("unsupported credential type"))
	}
}

type UpdateMFARequest struct {
	Type         string                 `json:"type" binding:"required,oneof=totp webauthn passkey"`
	CredentialID string                 `json:"credential_id,omitempty"`
	Enabled      patch.Optional[bool]   `json:"enabled,omitempty"`
	Label        patch.Optional[string] `json:"label,omitempty"`
}

func (h *Handler) UpdateMFA(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	var req UpdateMFARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	if !req.Enabled.IsPresent() && !req.Label.IsPresent() {
		h.writeError(c, errors.NewInvalidRequest("enabled or label is required"))
		return
	}
	if req.Enabled.IsPresent() && !req.Enabled.HasValue() {
		h.writeError(c, errors.NewInvalidRequest("enabled is required"))
		return
	}
	if req.Label.IsPresent() && !req.Label.HasValue() {
		h.writeError(c, errors.NewInvalidRequest("label is required"))
		return
	}

	ctx := c.Request.Context()

	switch models.CredentialType(req.Type) {
	case models.CredentialTypeTOTP:
		if !req.Enabled.HasValue() {
			h.writeError(c, errors.NewInvalidRequest("enabled is required for totp"))
			return
		}
		updates := patch.Collect(patch.Field("enabled", req.Enabled))
		if err := h.mfaSvc.UpdateCredential(ctx, openid, req.Type, "", updates); err != nil {
			h.writeError(c, errors.NewInvalidRequest(err.Error()))
			return
		}
	case models.CredentialTypeWebAuthn, models.CredentialTypePasskey:
		if req.CredentialID == "" {
			h.writeError(c, errors.NewInvalidRequest("credential_id is required"))
			return
		}
		updates := patch.Collect(
			patch.Field("label", req.Label),
			patch.Field("enabled", req.Enabled),
		)
		if err := h.mfaSvc.UpdateCredential(ctx, openid, req.Type, req.CredentialID, updates); err != nil {
			h.writeError(c, errors.NewInvalidRequest(err.Error()))
			return
		}
	default:
		h.writeError(c, errors.NewInvalidRequest("unsupported credential type"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"success": true})
}

type DeleteMFARequest struct {
	Type         string `json:"type" binding:"required,oneof=totp webauthn passkey"`
	CredentialID string `json:"credential_id,omitempty"`
}

func (h *Handler) DeleteMFA(c *gin.Context) {
	openid := guard.OpenID(c.Request.Context())
	if openid == "" {
		h.writeError(c, errors.NewInvalidToken("not authenticated"))
		return
	}

	var req DeleteMFARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	ctx := c.Request.Context()

	switch models.CredentialType(req.Type) {
	case models.CredentialTypeTOTP:
		if err := h.mfaSvc.DeleteCredential(ctx, openid, req.Type, ""); err != nil {
			h.writeError(c, errors.NewInvalidRequest(err.Error()))
			return
		}
	case models.CredentialTypeWebAuthn, models.CredentialTypePasskey:
		if req.CredentialID == "" {
			h.writeError(c, errors.NewInvalidRequest("credential_id is required"))
			return
		}
		if err := h.mfaSvc.DeleteCredential(ctx, openid, req.Type, req.CredentialID); err != nil {
			h.writeError(c, errors.NewInvalidRequest(err.Error()))
			return
		}
	default:
		h.writeError(c, errors.NewInvalidRequest("unsupported credential type"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"success": true})
}

type BeginPasswordResetRequest struct {
	RegistrationRequest string `json:"registration_request" binding:"required"`
}

type BeginPasswordResetResponse struct {
	UID                  string `json:"uid"`
	RegistrationResponse string `json:"registration_response"`
}

type FinishPasswordResetRequest struct {
	RegistrationRecord string `json:"registration_record" binding:"required"`
}

// BeginPasswordReset POST /api/password
// 统一入口（已登录 / 未登录）：校验并一次性消费 X-Challenge-Token，执行 OPAQUE 盲化评估并返回短期 uid。
// 若请求同时携带 Authorization: Bearer <UAT>，额外校验 ChallengeToken.sub 归属当前登录用户。
func (h *Handler) BeginPasswordReset(c *gin.Context) {
	ctx := c.Request.Context()

	var req BeginPasswordResetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	challengeToken := strings.TrimSpace(c.GetHeader(client.ChallengeTokenHeader))
	if challengeToken == "" {
		h.writeError(c, errors.NewInvalidRequest("X-Challenge-Token header is required"))
		return
	}

	expectedOpenID, err := h.optionalAuthenticatedOpenID(c)
	if err != nil {
		h.writeError(c, err)
		return
	}

	ct, err := h.verifyPasswordResetChallenge(ctx, challengeToken)
	if err != nil {
		h.writeError(c, err)
		return
	}

	user, err := h.resolvePasswordResetUser(ctx, expectedOpenID, ct)
	if err != nil {
		h.writeError(c, err)
		return
	}
	if !user.IsActive() {
		h.writeError(c, errors.NewAccessDenied("user account is disabled"))
		return
	}

	uid, regResp, err := h.passwordSvc.BeginRegistration(ctx, user.OpenID, req.RegistrationRequest)
	if err != nil {
		if stderrors.Is(err, opaque.ErrInvalidMessage) {
			h.writeError(c, errors.NewInvalidRequest("invalid opaque registration request"))
			return
		}
		h.writeError(c, err)
		return
	}

	c.JSON(http.StatusOK, &BeginPasswordResetResponse{
		UID:                  uid,
		RegistrationResponse: regResp,
	})
}

// FinishPasswordReset POST /api/password/:uid
// 原子消费短期注册会话 uid，校验并持久化 OPAQUE RegistrationRecord 到 t_user_credential。
func (h *Handler) FinishPasswordReset(c *gin.Context) {
	ctx := c.Request.Context()
	uid := strings.TrimSpace(c.Param("uid"))
	if uid == "" {
		h.writeError(c, errors.NewInvalidRequest("uid is required"))
		return
	}

	var req FinishPasswordResetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}

	openid, err := h.passwordSvc.FinishRegistration(ctx, uid, req.RegistrationRecord)
	if err != nil {
		switch {
		case stderrors.Is(err, opaque.ErrSessionNotFound):
			h.writeError(c, errors.NewChallengeExpired("password registration session expired or already used"))
		case stderrors.Is(err, opaque.ErrInvalidMessage):
			h.writeError(c, errors.NewInvalidRequest("invalid opaque registration record"))
		default:
			h.writeError(c, err)
		}
		return
	}

	h.invalidateUserCache(ctx, openid)
	c.Status(http.StatusNoContent)
}

func (h *Handler) writeError(c *gin.Context, err error) {
	authErr := errors.Resolve(c, err)
	c.JSON(authErr.HTTPStatus, authErr)
}

func (h *Handler) invalidateUserCache(ctx context.Context, openid string) {
	if openid != "" && h.userCache != nil {
		h.userCache.InvalidateUser(ctx, openid)
	}
}

func (h *Handler) verifyPasswordResetChallenge(ctx context.Context, challengeToken string) (*tokendef.ChallengeToken, error) {
	if h.tokenVerifier == nil {
		return nil, errors.NewInvalidRequest("challenge token verifier is not configured")
	}
	verifiedToken, err := h.tokenVerifier.Verify(ctx, challengeToken)
	if err != nil {
		return nil, errors.NewChallengeExpired("invalid or expired challenge token")
	}
	ct, ok := verifiedToken.(*tokendef.ChallengeToken)
	if !ok {
		return nil, errors.NewChallengeExpired("invalid challenge token type")
	}
	if ct.Audience() != h.audience || ct.Subject() == "" {
		return nil, errors.NewChallengeExpired("challenge token is not valid for password reset")
	}
	switch ct.GetType() {
	case ChallengeTypeStaffReset:
		if !slices.Contains([]tokendef.ChannelType{
			tokendef.ChannelTypeEmailOTP,
			tokendef.ChannelTypeTOTP,
			tokendef.ChannelTypeWebAuthn,
		}, ct.Channel()) {
			return nil, errors.NewChallengeExpired("challenge token channel is not valid for " + ChallengeTypeStaffReset)
		}
		return ct, nil
	case ChallengeTypeUserReset:
		if !slices.Contains([]tokendef.ChannelType{
			tokendef.ChannelTypeSmsOTP,
			tokendef.ChannelTypeTOTP,
			tokendef.ChannelTypeWebAuthn,
		}, ct.Channel()) {
			return nil, errors.NewChallengeExpired("challenge token channel is not valid for " + ChallengeTypeUserReset)
		}
		return ct, nil
	default:
		return nil, errors.NewChallengeExpired("challenge token is not valid for password reset")
	}
}

func (h *Handler) verifyChallenge(
	ctx context.Context,
	challengeToken string,
	expectedTypes []string,
	allowedChannels ...tokendef.ChannelType,
) (*tokendef.ChallengeToken, error) {
	if h.tokenVerifier == nil {
		return nil, errors.NewInvalidRequest("challenge token verifier is not configured")
	}
	verifiedToken, err := h.tokenVerifier.Verify(ctx, challengeToken)
	if err != nil {
		return nil, errors.NewChallengeExpired("invalid or expired challenge token")
	}
	ct, ok := verifiedToken.(*tokendef.ChallengeToken)
	if !ok {
		return nil, errors.NewChallengeExpired("invalid challenge token type")
	}
	if ct.Audience() != h.audience || !slices.Contains(expectedTypes, ct.GetType()) || ct.Subject() == "" {
		return nil, errors.NewChallengeExpired("challenge token is not valid for requested operation")
	}
	if len(allowedChannels) > 0 && !slices.Contains(allowedChannels, ct.Channel()) {
		return nil, errors.NewChallengeExpired("challenge token channel is not valid for " + ct.GetType())
	}
	return ct, nil
}

func (h *Handler) optionalAuthenticatedOpenID(c *gin.Context) (string, error) {
	authHeader := strings.TrimSpace(c.GetHeader(client.AuthorizationHeader))
	if authHeader == "" {
		return "", nil
	}
	rawToken := client.TrimBearer(authHeader)
	if rawToken == "" {
		return "", errors.NewInvalidToken("invalid authorization header")
	}
	verified, err := h.tokenVerifier.Verify(c.Request.Context(), rawToken)
	if err != nil {
		return "", errors.NewInvalidToken("invalid access token")
	}
	uat, ok := verified.(*tokendef.UserAccessToken)
	if !ok || uat.Audience() != h.audience || uat.OpenID() == "" {
		return "", errors.NewInvalidToken("invalid access token")
	}
	return uat.OpenID(), nil
}

func (h *Handler) resolvePasswordResetUser(ctx context.Context, expectedOpenID string, ct *tokendef.ChallengeToken) (*models.UserWithDecrypted, error) {
	subject := ct.Subject()
	switch {
	case ct.Channel().IsMFA():
		if expectedOpenID != "" && subject != expectedOpenID {
			return nil, errors.NewAccessDenied("challenge token does not match current user")
		}
		return h.hermes.GetUserByOpenID(ctx, subject)
	case ct.Channel().IsEmail():
		return h.resolvePasswordResetByContact(ctx, expectedOpenID, subject, true)
	case ct.Channel().IsMobile():
		return h.resolvePasswordResetByContact(ctx, expectedOpenID, subject, false)
	default:
		return nil, errors.NewChallengeExpired("challenge token channel is not valid for " + ct.GetType())
	}
}

func (h *Handler) resolvePasswordResetByContact(ctx context.Context, expectedOpenID, subject string, isEmail bool) (*models.UserWithDecrypted, error) {
	if expectedOpenID != "" {
		user, err := h.hermes.GetUserByOpenID(ctx, expectedOpenID)
		if err != nil {
			return nil, err
		}
		if isEmail {
			if user.Email == nil || !strings.EqualFold(*user.Email, subject) {
				return nil, errors.NewAccessDenied("challenge token does not match current user")
			}
			return user, nil
		}
		if user.Phone == "" || user.Phone != subject {
			return nil, errors.NewAccessDenied("challenge token does not match current user")
		}
		return user, nil
	}
	if isEmail {
		return h.hermes.GetUserByEmail(ctx, subject)
	}
	return h.hermes.GetUserByPhone(ctx, subject)
}

func normalizeVerifiedEmail(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", false
	}
	return addr.Address, true
}

func normalizeVerifiedPhone(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	digits := strings.TrimPrefix(trimmed, "+")
	if len(digits) < 7 || len(digits) > 15 {
		return "", false
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return "", false
		}
	}
	return trimmed, true
}

func (h *Handler) beginWebAuthnRegistration(c *gin.Context, openID, credType string) {
	ctx := c.Request.Context()

	user, err := h.hermes.GetUserByOpenID(ctx, openID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	resp, err := h.mfaSvc.CreateWebAuthnEnrollment(ctx, user)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"type":    credType,
		"uid":     resp.ChallengeID,
		"options": resp.Options,
	})
}

func (h *Handler) finishWebAuthnRegistration(c *gin.Context, openID, credType, uid string, credentialJSON jsontext.Value) {
	if uid == "" {
		h.writeError(c, errors.NewInvalidRequest("uid is required"))
		return
	}
	if len(credentialJSON) == 0 {
		h.writeError(c, errors.NewInvalidRequest("credential data is required"))
		return
	}

	c.Request.Body = io.NopCloser(bytes.NewReader(credentialJSON))
	credInfo, err := h.mfaSvc.ConfirmWebAuthnEnrollment(c.Request.Context(), openID, uid, c.Request)
	if err != nil {
		h.writeError(c, errors.NewInvalidRequest(err.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"type":          credType,
		"success":       true,
		"credential_id": base64.RawURLEncoding.EncodeToString(credInfo.ID),
	})
}
