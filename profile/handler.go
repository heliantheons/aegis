package profile

import (
	"bytes"
	"context"
	"encoding/base64"
	stderrors "errors"
	"io"
	"net/http"
	"net/mail"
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
	ChallengeTypeResetPassword = "reset_password"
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
	Email    patch.Optional[string] `json:"email,omitempty"`
	Phone    patch.Optional[string] `json:"phone,omitempty"`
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
		patch.Field("email", req.Email),
		patch.Field("phone", req.Phone),
	)

	if len(updates) == 0 {
		h.writeError(c, errors.NewInvalidRequest("no fields to update"))
		return
	}

	if err := h.hermes.PatchUser(ctx, openid, updates); err != nil {
		h.writeError(c, err)
		return
	}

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

	challengeToken := extractHeaderToken(c.GetHeader(client.ChallengeTokenHeader))
	if challengeToken == "" {
		h.writeError(c, errors.NewInvalidRequest("X-Challenge-Token header is required"))
		return
	}

	expectedOpenID, err := h.optionalAuthenticatedOpenID(c)
	if err != nil {
		h.writeError(c, err)
		return
	}

	subject, err := h.verifyPasswordResetChallenge(ctx, challengeToken)
	if err != nil {
		h.writeError(c, err)
		return
	}

	user, err := h.resolvePasswordResetUser(ctx, expectedOpenID, subject)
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

	if openid != "" {
		h.userCache.InvalidateUser(ctx, openid)
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) writeError(c *gin.Context, err error) {
	authErr := errors.Resolve(c, err)
	c.JSON(authErr.HTTPStatus, authErr)
}

func (h *Handler) verifyPasswordResetChallenge(ctx context.Context, challengeToken string) (string, error) {
	verifiedToken, err := h.tokenVerifier.Verify(ctx, challengeToken)
	if err != nil {
		return "", errors.NewChallengeExpired("invalid or expired challenge token")
	}
	ct, ok := verifiedToken.(*tokendef.ChallengeToken)
	if !ok {
		return "", errors.NewChallengeExpired("invalid challenge token type")
	}
	if ct.Audience() != h.audience || ct.GetType() != ChallengeTypeResetPassword || ct.Subject() == "" {
		return "", errors.NewChallengeExpired("challenge token is not valid for password reset")
	}
	return ct.Subject(), nil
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

func (h *Handler) resolvePasswordResetUser(ctx context.Context, expectedOpenID, subject string) (*models.UserWithDecrypted, error) {
	if expectedOpenID != "" {
		user, err := h.hermes.GetUserByOpenID(ctx, expectedOpenID)
		if err != nil {
			return nil, err
		}
		if !matchesChallengeSubject(user, subject) {
			return nil, errors.NewAccessDenied("challenge token does not match current user")
		}
		return user, nil
	}

	if _, err := mail.ParseAddress(subject); err == nil {
		user, err := h.hermes.GetUserByEmail(ctx, subject)
		if err != nil {
			return nil, err
		}
		return user, nil
	}

	user, err := h.hermes.GetUserByOpenID(ctx, subject)
	if err != nil {
		return nil, err
	}
	return user, nil
}

func matchesChallengeSubject(user *models.UserWithDecrypted, subject string) bool {
	if user == nil || subject == "" {
		return false
	}
	if subject == user.OpenID {
		return true
	}
	if user.Email != nil && strings.EqualFold(*user.Email, subject) {
		return true
	}
	return user.Phone != "" && user.Phone == subject
}

func extractHeaderToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if token := client.TrimBearer(trimmed); token != "" {
		return strings.TrimSpace(token)
	}
	return trimmed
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
