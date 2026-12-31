package profile

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	bytemare "github.com/bytemare/opaque"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/heliantheons/aegis-go/guard"
	"github.com/heliantheons/aegis-go/utilities/client"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/opaque"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/rpc/hermes"
)

type fakeHermesConn struct {
	mu         sync.Mutex
	users      map[string]*hermesv1.User
	phones     map[string]string                   // openid -> decrypted phone
	creds      map[string]*hermesv1.UserCredential // credential_id -> cred
	identities map[string][]*hermesv1.UserIdentity
}

func newFakeHermesConn(users ...*hermesv1.User) *fakeHermesConn {
	store := &fakeHermesConn{
		users:      make(map[string]*hermesv1.User, len(users)),
		phones:     make(map[string]string),
		creds:      make(map[string]*hermesv1.UserCredential),
		identities: make(map[string][]*hermesv1.UserIdentity),
	}
	for _, u := range users {
		store.users[u.Openid] = proto.CloneOf(u)
	}
	return store
}

func (f *fakeHermesConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, status.Error(codes.Unimplemented, "stream not implemented")
}

func (f *fakeHermesConn) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	replyMsg, ok := reply.(proto.Message)
	if !ok {
		return status.Error(codes.InvalidArgument, "invalid reply type")
	}

	switch method {
	case hermesv1.UserService_GetDecryptedUser_FullMethodName:
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		u, ok := f.users[req.GetOpenid()]
		if !ok {
			return status.Error(codes.NotFound, "user not found")
		}
		proto.Merge(replyMsg, &hermesv1.DecryptedUser{
			User:  proto.CloneOf(u),
			Phone: f.phones[req.GetOpenid()],
		})
		return nil

	case hermesv1.UserService_GetByEmail_FullMethodName:
		req, ok := args.(*hermesv1.GetByEmailRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		for _, u := range f.users {
			if u.Email != nil && strings.EqualFold(*u.Email, req.GetEmail()) {
				proto.Merge(replyMsg, &hermesv1.DecryptedUser{User: proto.CloneOf(u), Phone: f.phones[u.Openid]})
				return nil
			}
		}
		return status.Error(codes.NotFound, "user not found")

	case hermesv1.UserService_GetByPhonePlain_FullMethodName:
		req, ok := args.(*hermesv1.GetByPhonePlainRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		for openid, phone := range f.phones {
			if phone == req.GetPhone() {
				if u, exists := f.users[openid]; exists {
					proto.Merge(replyMsg, &hermesv1.DecryptedUser{User: proto.CloneOf(u), Phone: phone})
					return nil
				}
			}
		}
		return status.Error(codes.NotFound, "user not found")

	case hermesv1.UserService_PatchUser_FullMethodName:
		req, ok := args.(*hermesv1.PatchUserRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		u, ok := f.users[req.GetOpenid()]
		if !ok {
			return status.Error(codes.NotFound, "user not found")
		}
		if req.Nickname != nil {
			n := *req.Nickname
			u.Nickname = &n
		}
		if req.Picture != nil {
			p := *req.Picture
			u.Picture = &p
		}
		if req.Email != nil {
			for otherID, other := range f.users {
				if otherID != u.Openid && other.Email != nil && strings.EqualFold(*other.Email, *req.Email) {
					return status.Error(codes.AlreadyExists, "duplicate key uk_email")
				}
			}
			e := *req.Email
			u.Email = &e
		}
		if req.EmailVerified != nil {
			u.EmailVerified = *req.EmailVerified
		}
		if req.Phone != nil {
			if *req.Phone == "" {
				delete(f.phones, u.Openid)
			} else {
				for otherID, otherPhone := range f.phones {
					if otherID != u.Openid && otherPhone == *req.Phone {
						return status.Error(codes.AlreadyExists, "duplicate key uk_phone")
					}
				}
				f.phones[u.Openid] = *req.Phone
			}
		}
		proto.Merge(replyMsg, proto.CloneOf(u))
		return nil

	case hermesv1.UserService_CreateCredential_FullMethodName:
		req, ok := args.(*hermesv1.CreateCredentialRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		credID := req.GetCredentialId()
		f.creds[credID] = &hermesv1.UserCredential{
			Openid:       req.GetOpenid(),
			Type:         req.GetType(),
			CredentialId: &credID,
			Label:        req.GetLabel(),
			Enabled:      true,
			Secret:       req.GetSecret(),
		}
		return nil

	case hermesv1.UserService_GetUserCredentialsByType_FullMethodName:
		req, ok := args.(*hermesv1.GetCredentialsByTypeRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		var list []*hermesv1.UserCredential
		for _, c := range f.creds {
			if c.Openid == req.GetOpenid() && c.Type == req.GetType() {
				list = append(list, proto.CloneOf(c))
			}
		}
		proto.Merge(replyMsg, &hermesv1.UserCredentialList{Credentials: list})
		return nil

	case hermesv1.UserService_PatchCredential_FullMethodName:
		req, ok := args.(*hermesv1.PatchCredentialRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		c, ok := f.creds[req.GetCredentialId()]
		if !ok {
			return status.Error(codes.NotFound, "credential not found")
		}
		if req.Secret != nil {
			c.Secret = *req.Secret
		}
		if req.Enabled != nil {
			c.Enabled = *req.Enabled
		}
		return nil

	case hermesv1.UserService_GetIdentities_FullMethodName:
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return status.Error(codes.InvalidArgument, "invalid request type")
		}
		list := make([]*hermesv1.UserIdentity, 0, len(f.identities[req.GetOpenid()]))
		for _, id := range f.identities[req.GetOpenid()] {
			list = append(list, proto.CloneOf(id))
		}
		proto.Merge(replyMsg, &hermesv1.IdentityList{Identities: list})
		return nil

	default:
		return status.Errorf(codes.Unimplemented, "unexpected grpc method %s", method)
	}
}

type fakeTokenVerifier struct {
	mu     sync.Mutex
	tokens map[string]tokendef.Token
}

func (v *fakeTokenVerifier) Verify(_ context.Context, tokenString string) (tokendef.Token, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	tok, ok := v.tokens[tokenString]
	if !ok {
		return nil, errors.New("invalid or consumed token")
	}
	if tok.Type() == tokendef.TokenTypeChallenge {
		delete(v.tokens, tokenString)
	}
	return tok, nil
}

type fakeSessionStore struct {
	mu     sync.Mutex
	regs   map[string]*cache.OPAQUERegistrationSession
	logins map[string]*cache.OPAQUELoginSession
}

func newFakeSessionStore() *fakeSessionStore {
	return &fakeSessionStore{
		regs:   make(map[string]*cache.OPAQUERegistrationSession),
		logins: make(map[string]*cache.OPAQUELoginSession),
	}
}

func (s *fakeSessionStore) SaveOPAQUERegistrationSession(_ context.Context, uid string, session *cache.OPAQUERegistrationSession, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *session
	s.regs[uid] = &copied
	return nil
}

func (s *fakeSessionStore) ConsumeOPAQUERegistrationSession(_ context.Context, uid string) (*cache.OPAQUERegistrationSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.regs[uid]
	if !ok {
		return nil, cache.ErrNotFound
	}
	delete(s.regs, uid)
	return session, nil
}

func (s *fakeSessionStore) SaveOPAQUELoginSession(_ context.Context, session *cache.OPAQUELoginSession, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *session
	s.logins[session.FlowID] = &copied
	return nil
}

func (s *fakeSessionStore) ConsumeOPAQUELoginSession(_ context.Context, flowID string) (*cache.OPAQUELoginSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.logins[flowID]
	if !ok {
		return nil, cache.ErrNotFound
	}
	delete(s.logins, flowID)
	return session, nil
}

type fakeUserCache struct {
	mu          sync.Mutex
	invalidated []string
}

func (c *fakeUserCache) InvalidateUser(_ context.Context, openid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidated = append(c.invalidated, openid)
}

func makeChallengeToken(audience, bizType string, channel tokendef.ChannelType, subject string) tokendef.Token {
	return tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience(audience).
		ExpiresIn(5 * time.Minute).
		Build(tokendef.NewChallengeTokenBuilder().Subject(subject).Type(bizType).Channel(channel))
}

func makeUAT(audience, openid string) tokendef.Token {
	return tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience(audience).
		ExpiresIn(time.Hour).
		Build(tokendef.NewUserAccessTokenBuilder().OpenID(openid))
}

func withOpenID(openid string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if openid != "" {
			uat := makeUAT("iris", openid)
			if accessToken, ok := uat.(tokendef.AccessToken); ok {
				ctx := guard.WithTokenContext(c.Request.Context(), &guard.TokenContext{
					AccessToken: accessToken,
				})
				c.Request = c.Request.WithContext(ctx)
			}
		}
		c.Next()
	}
}

func newTestOPAQUEService(t *testing.T, hermesClient *hermes.Client) *opaque.Service {
	t.Helper()
	seed := make([]byte, 48)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	svc, err := opaque.NewServiceFromSeed(seed, hermesClient, newFakeSessionStore())
	if err != nil {
		t.Fatalf("NewServiceFromSeed() error = %v", err)
	}
	return svc
}

func doJSON(t *testing.T, router *gin.Engine, method, path string, headers map[string]string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func ptrStr(s string) *string { return &s }

func TestGetProfileAndUpdateProfileRejectsLegacyPasswordField(t *testing.T) {
	gin.SetMode(gin.TestMode)

	hermesClient := hermes.New(newFakeHermesConn(
		&hermesv1.User{Openid: "user-1", Email: ptrStr("alice@example.com"), Status: 0},
	))
	opaqueSvc := newTestOPAQUEService(t, hermesClient)

	h := NewHandler(hermesClient, nil, opaqueSvc, nil, nil, "iris")
	router := gin.New()
	router.GET("/api/profile", withOpenID("user-1"), h.GetProfile)
	router.PATCH("/api/profile", withOpenID("user-1"), h.UpdateProfile)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/profile", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/profile status = %d, want 200", rec.Code)
	}
	var resp ProfileResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.HasPassword {
		t.Fatalf("GET /api/profile has_password = true, want false before registration")
	}

	// Legacy password/old_password and sensitive email/phone fields must not be accepted by PATCH /api/profile
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{
			name: "password fields",
			body: map[string]any{"old_password": "old", "password": "NewPassword123!"},
		},
		{
			name: "plaintext email",
			body: map[string]any{"email": "spoofed@example.com"},
		},
		{
			name: "plaintext phone",
			body: map[string]any{"phone": "13800138000"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patchRec := doJSON(t, router, http.MethodPatch, "/api/profile", nil, tc.body)
			if patchRec.Code != http.StatusBadRequest {
				t.Fatalf("PATCH /api/profile with %s status = %d, want 400", tc.name, patchRec.Code)
			}
		})
	}
}

func TestOPAQUEPasswordResetUnauthenticatedAndAuthenticatedFlows(t *testing.T) {
	gin.SetMode(gin.TestMode)

	conn := newFakeHermesConn(
		&hermesv1.User{Openid: "user-1", Email: ptrStr("alice@example.com"), Status: 0},
		&hermesv1.User{Openid: "user-2", Email: ptrStr("bob@example.com"), Status: 0},
		&hermesv1.User{Openid: "user-disabled", Email: ptrStr("disabled@example.com"), Status: 1},
	)
	conn.phones["user-2"] = "13800138000"
	hermesClient := hermes.New(conn)
	opaqueSvc := newTestOPAQUEService(t, hermesClient)
	userCache := &fakeUserCache{}
	verifier := &fakeTokenVerifier{
		tokens: map[string]tokendef.Token{
			"alice-uat":            makeUAT("iris", "user-1"),
			"valid-email-token":    makeChallengeToken("iris", ChallengeTypeStaffReset, tokendef.ChannelTypeEmailOTP, "alice@example.com"),
			"valid-user-sms-token": makeChallengeToken("iris", ChallengeTypeUserReset, tokendef.ChannelTypeSmsOTP, "13800138000"),
			"alice-totp-token":     makeChallengeToken("iris", ChallengeTypeStaffReset, tokendef.ChannelTypeTOTP, "user-1"),
			"alice-webauthn-token": makeChallengeToken("iris", ChallengeTypeStaffReset, tokendef.ChannelTypeWebAuthn, "user-1"),
			"bob-email-token":      makeChallengeToken("iris", ChallengeTypeStaffReset, tokendef.ChannelTypeEmailOTP, "bob@example.com"),
			"wrong-type-token":     makeChallengeToken("iris", "staff:verify", tokendef.ChannelTypeEmailOTP, "alice@example.com"),
			"legacy-reset-token":   makeChallengeToken("iris", "reset_password", tokendef.ChannelTypeEmailOTP, "alice@example.com"),
			"wrong-channel-token":  makeChallengeToken("iris", ChallengeTypeStaffReset, tokendef.ChannelTypeWechatMP, "13800138000"),
			"user-email-token":     makeChallengeToken("iris", ChallengeTypeUserReset, tokendef.ChannelTypeEmailOTP, "bob@example.com"),
			"user-wxmp-token":      makeChallengeToken("iris", ChallengeTypeUserReset, tokendef.ChannelTypeWechatMP, "13800138000"),
			"wrong-audience-token": makeChallengeToken("hermes", ChallengeTypeStaffReset, tokendef.ChannelTypeEmailOTP, "alice@example.com"),
			"disabled-user-token":  makeChallengeToken("iris", ChallengeTypeStaffReset, tokendef.ChannelTypeEmailOTP, "disabled@example.com"),
		},
	}

	h := NewHandler(hermesClient, nil, opaqueSvc, verifier, userCache, "iris")
	router := gin.New()
	router.GET("/api/profile", withOpenID("user-1"), h.GetProfile)
	router.POST("/api/password", h.BeginPasswordReset)
	router.POST("/api/password/:uid", h.FinishPasswordReset)

	// 1. Unauthenticated 2-step OPAQUE registration
	c1, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	regReq, err := c1.RegistrationInit([]byte("NewPass123!"))
	if err != nil {
		t.Fatal(err)
	}
	regReqB64 := base64.RawURLEncoding.EncodeToString(regReq.Serialize())

	beginRec := doJSON(t, router, http.MethodPost, "/api/password", map[string]string{
		client.ChallengeTokenHeader: "valid-email-token",
	}, map[string]any{
		"registration_request": regReqB64,
	})
	if beginRec.Code != http.StatusOK {
		t.Fatalf("POST /api/password status = %d, want 200, body=%s", beginRec.Code, beginRec.Body.String())
	}
	var beginResp BeginPasswordResetResponse
	if err := json.Unmarshal(beginRec.Body.Bytes(), &beginResp); err != nil {
		t.Fatal(err)
	}
	if beginResp.UID == "" || beginResp.RegistrationResponse == "" {
		t.Fatalf("beginResp missing uid or registration_response: %+v", beginResp)
	}

	// Replaying the same X-Challenge-Token must be rejected (422)
	replayTokenRec := doJSON(t, router, http.MethodPost, "/api/password", map[string]string{
		client.ChallengeTokenHeader: "valid-email-token",
	}, map[string]any{
		"registration_request": regReqB64,
	})
	if replayTokenRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("replayed X-Challenge-Token status = %d, want 422", replayTokenRec.Code)
	}

	// Complete OPAQUE Registration on client and submit to POST /api/password/:uid
	regRespBytes, err := base64.RawURLEncoding.DecodeString(beginResp.RegistrationResponse)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := c1.Deserialize.RegistrationResponse(regRespBytes)
	if err != nil {
		t.Fatal(err)
	}
	regRecord, _, err := c1.RegistrationFinalize(regResp, nil, []byte(opaque.ServerIdentity))
	if err != nil {
		t.Fatal(err)
	}
	regRecordB64 := base64.RawURLEncoding.EncodeToString(regRecord.Serialize())

	finishRec := doJSON(t, router, http.MethodPost, "/api/password/"+beginResp.UID, nil, map[string]any{
		"registration_record": regRecordB64,
	})
	if finishRec.Code != http.StatusNoContent || finishRec.Body.Len() != 0 {
		t.Fatalf("POST /api/password/:uid = %d %q, want 204 empty body", finishRec.Code, finishRec.Body.String())
	}

	// Replaying Finish with same uid must be rejected (422)
	replayUIDRec := doJSON(t, router, http.MethodPost, "/api/password/"+beginResp.UID, nil, map[string]any{
		"registration_record": regRecordB64,
	})
	if replayUIDRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("replayed uid status = %d, want 422", replayUIDRec.Code)
	}

	// Profile now reports has_password = true
	profileReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/profile", nil)
	profileRec := httptest.NewRecorder()
	router.ServeHTTP(profileRec, profileReq)
	var prof ProfileResponse
	if err := json.Unmarshal(profileRec.Body.Bytes(), &prof); err != nil {
		t.Fatal(err)
	}
	if !prof.HasPassword {
		t.Fatalf("GET /api/profile has_password = false, want true after OPAQUE registration")
	}

	// 2. Authenticated cross-user mismatch must be rejected (403)
	mismatchRec := doJSON(t, router, http.MethodPost, "/api/password", map[string]string{
		client.AuthorizationHeader:  "Bearer alice-uat",
		client.ChallengeTokenHeader: "bob-email-token",
	}, map[string]any{
		"registration_request": regReqB64,
	})
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("cross-user Bearer + ChallengeToken status = %d, want 403", mismatchRec.Code)
	}

	// 3. Authenticated own TOTP challenge token succeeds
	ownRec := doJSON(t, router, http.MethodPost, "/api/password", map[string]string{
		client.AuthorizationHeader:  "Bearer alice-uat",
		client.ChallengeTokenHeader: "alice-totp-token",
	}, map[string]any{
		"registration_request": regReqB64,
	})
	if ownRec.Code != http.StatusOK {
		t.Fatalf("authenticated own TOTP begin status = %d, want 200, body=%s", ownRec.Code, ownRec.Body.String())
	}

	// 3b. Authenticated own WebAuthn challenge token succeeds
	ownWebAuthnRec := doJSON(t, router, http.MethodPost, "/api/password", map[string]string{
		client.AuthorizationHeader:  "Bearer alice-uat",
		client.ChallengeTokenHeader: "alice-webauthn-token",
	}, map[string]any{
		"registration_request": regReqB64,
	})
	if ownWebAuthnRec.Code != http.StatusOK {
		t.Fatalf("authenticated own WebAuthn begin status = %d, want 200, body=%s", ownWebAuthnRec.Code, ownWebAuthnRec.Body.String())
	}

	// 3c. Unauthenticated user:reset with sms-code challenge token succeeds
	userMobileRec := doJSON(t, router, http.MethodPost, "/api/password", map[string]string{
		client.ChallengeTokenHeader: "valid-user-sms-token",
	}, map[string]any{
		"registration_request": regReqB64,
	})
	if userMobileRec.Code != http.StatusOK {
		t.Fatalf("user:reset sms-code begin status = %d, want 200, body=%s", userMobileRec.Code, userMobileRec.Body.String())
	}

	// 4. Reject wrong type, wrong channel, wrong audience, disabled user, and missing header
	for _, tc := range []struct {
		name   string
		token  string
		status int
	}{
		{"missing challenge header", "", http.StatusBadRequest},
		{"wrong challenge type", "wrong-type-token", http.StatusUnprocessableEntity},
		{"legacy reset_password rejected", "legacy-reset-token", http.StatusUnprocessableEntity},
		{"wrong challenge channel for staff:reset", "wrong-channel-token", http.StatusUnprocessableEntity},
		{"wrong challenge channel for user:reset", "user-email-token", http.StatusUnprocessableEntity},
		{"exchange channel wxmp rejected for user:reset", "user-wxmp-token", http.StatusUnprocessableEntity},
		{"wrong audience", "wrong-audience-token", http.StatusUnprocessableEntity},
		{"disabled user", "disabled-user-token", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{}
			if tc.token != "" {
				headers[client.ChallengeTokenHeader] = tc.token
			}
			rec := doJSON(t, router, http.MethodPost, "/api/password", headers, map[string]any{
				"registration_request": regReqB64,
			})
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d, body=%s", rec.Code, tc.status, rec.Body.String())
			}
		})
	}
}

func TestListIdentitiesHidesGlobalIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)

	conn := newFakeHermesConn(&hermesv1.User{Openid: "user-1", Status: 0})
	ts := timestamppb.New(time.Date(2026, 8, 25, 0, 0, 0, 0, time.UTC))
	conn.identities["user-1"] = []*hermesv1.UserIdentity{
		{Id: 1, Domain: "platform", Openid: "user-1", Idp: "global", TOpenid: "user-1", CreatedAt: ts},
		{Id: 2, Domain: "platform", Openid: "user-1", Idp: "staff", TOpenid: "alice", CreatedAt: ts},
		{Id: 3, Domain: "platform", Openid: "user-1", Idp: "github", TOpenid: "gh-123", CreatedAt: ts},
	}

	h := NewHandler(hermes.New(conn), nil, nil, nil, nil, "iris")
	router := gin.New()
	router.GET("/api/identities", withOpenID("user-1"), h.ListIdentities)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/identities", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/identities status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Identities []IdentityResponse `json:"identities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Identities) != 2 {
		t.Fatalf("len(identities) = %d, want 2 (global must be hidden): %+v", len(resp.Identities), resp.Identities)
	}
	for _, id := range resp.Identities {
		if id.IDP == "global" {
			t.Fatalf("global identity leaked in response: %+v", resp.Identities)
		}
	}
	if resp.Identities[0].IDP != "staff" || resp.Identities[1].IDP != "github" {
		t.Fatalf("unexpected identities: %+v", resp.Identities)
	}
}

func TestUpdateEmailAndPhoneRequireVerifiedChallengeToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	conn := newFakeHermesConn(
		&hermesv1.User{Openid: "user-1", Email: ptrStr("old@example.com"), Status: 0},
		&hermesv1.User{Openid: "user-2", Email: ptrStr("taken@example.com"), Status: 0},
	)
	conn.phones["user-2"] = "13900139000"

	hermesClient := hermes.New(conn)
	opaqueSvc := newTestOPAQUEService(t, hermesClient)
	userCache := &fakeUserCache{}
	verifier := &fakeTokenVerifier{
		tokens: map[string]tokendef.Token{
			"valid-email":         makeChallengeToken("iris", ChallengeTypeStaffEmail, tokendef.ChannelTypeEmailOTP, "new@example.com"),
			"valid-user-email":    makeChallengeToken("iris", ChallengeTypeUserEmail, tokendef.ChannelTypeEmailOTP, "user@example.com"),
			"taken-email":         makeChallengeToken("iris", ChallengeTypeStaffEmail, tokendef.ChannelTypeEmailOTP, "taken@example.com"),
			"email-wrong-type":    makeChallengeToken("iris", ChallengeTypeMFAVerify, tokendef.ChannelTypeEmailOTP, "new@example.com"),
			"email-wrong-channel": makeChallengeToken("iris", ChallengeTypeStaffEmail, tokendef.ChannelTypeTOTP, "new@example.com"),
			"email-wrong-aud":     makeChallengeToken("hermes", ChallengeTypeStaffEmail, tokendef.ChannelTypeEmailOTP, "new@example.com"),
			"email-bad-subject":   makeChallengeToken("iris", ChallengeTypeStaffEmail, tokendef.ChannelTypeEmailOTP, "13800138000"),
			"email-display-name":  makeChallengeToken("iris", ChallengeTypeStaffEmail, tokendef.ChannelTypeEmailOTP, "Alice <alice@example.com>"),
			"valid-phone":         makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeWechatMP, "13800138000"),
			"valid-ttmp-phone":    makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeTTMP, "13800138002"),
			"valid-e164-phone":    makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeSmsOTP, "+8613800138001"),
			"taken-phone":         makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeWechatMP, "13900139000"),
			"phone-wrong-type":    makeChallengeToken("iris", ChallengeTypeMFAVerify, tokendef.ChannelTypeSmsOTP, "13800138000"),
			"phone-wrong-channel": makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeEmailOTP, "13800138000"),
			"phone-totp-channel":  makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeTOTP, "user-1"),
			"phone-wrong-aud":     makeChallengeToken("ambrosia", ChallengeTypeUserPhone, tokendef.ChannelTypeWechatMP, "13800138000"),
			"phone-bad-subject":   makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeSmsOTP, "new@example.com"),
			"phone-short":         makeChallengeToken("iris", ChallengeTypeUserPhone, tokendef.ChannelTypeSmsOTP, "12345"),
		},
	}

	h := NewHandler(hermesClient, nil, opaqueSvc, verifier, userCache, "iris")
	router := gin.New()
	router.PUT("/api/email", withOpenID("user-1"), h.UpdateEmail)
	router.PUT("/api/phone", withOpenID("user-1"), h.UpdatePhone)
	router.DELETE("/api/phone", withOpenID("user-1"), h.DeletePhone)
	router.PUT("/api/unauth/email", h.UpdateEmail)
	router.PUT("/api/unauth/phone", h.UpdatePhone)
	router.DELETE("/api/unauth/phone", h.DeletePhone)

	// 1. Update email succeeds with verified staff:email email-code ChallengeToken
	emailReq := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/email", nil)
	emailReq.Header.Set(client.ChallengeTokenHeader, "valid-email")
	emailRec := httptest.NewRecorder()
	router.ServeHTTP(emailRec, emailReq)
	if emailRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/email status = %d, want 200, body=%s", emailRec.Code, emailRec.Body.String())
	}
	var emailProf ProfileResponse
	if err := json.Unmarshal(emailRec.Body.Bytes(), &emailProf); err != nil {
		t.Fatal(err)
	}
	if emailProf.Email == nil || *emailProf.Email != "new@example.com" || !emailProf.EmailVerified {
		t.Fatalf("PUT /api/email returned email=%v verified=%v, want new@example.com verified=true", emailProf.Email, emailProf.EmailVerified)
	}

	// 1b. Update email also accepts verified user:email email-code ChallengeToken
	userEmailReq := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/email", nil)
	userEmailReq.Header.Set(client.ChallengeTokenHeader, "valid-user-email")
	userEmailRec := httptest.NewRecorder()
	router.ServeHTTP(userEmailRec, userEmailReq)
	if userEmailRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/email (user:email) status = %d, want 200, body=%s", userEmailRec.Code, userEmailRec.Body.String())
	}

	// Replaying the consumed email token must fail (422)
	replayEmailReq := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/email", nil)
	replayEmailReq.Header.Set(client.ChallengeTokenHeader, "valid-email")
	replayEmailRec := httptest.NewRecorder()
	router.ServeHTTP(replayEmailRec, replayEmailReq)
	if replayEmailRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("replayed PUT /api/email status = %d, want 422", replayEmailRec.Code)
	}

	// 2. Update phone succeeds with wxmp, ttmp, and sms-code verified ChallengeTokens
	for _, tc := range []struct {
		token string
		want  string
	}{
		{"valid-phone", "13800138000"},
		{"valid-ttmp-phone", "13800138002"},
		{"valid-e164-phone", "+8613800138001"},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/phone", nil)
		req.Header.Set(client.ChallengeTokenHeader, tc.token)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT /api/phone (%s) status = %d, want 200, body=%s", tc.token, rec.Code, rec.Body.String())
		}
		var prof ProfileResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &prof); err != nil {
			t.Fatal(err)
		}
		if prof.Phone != tc.want {
			t.Fatalf("PUT /api/phone (%s) returned phone = %q, want %q", tc.token, prof.Phone, tc.want)
		}
	}

	// Replaying the consumed phone token must fail (422)
	replayPhoneReq := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/phone", nil)
	replayPhoneReq.Header.Set(client.ChallengeTokenHeader, "valid-phone")
	replayPhoneRec := httptest.NewRecorder()
	router.ServeHTTP(replayPhoneRec, replayPhoneReq)
	if replayPhoneRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("replayed PUT /api/phone status = %d, want 422", replayPhoneRec.Code)
	}

	// 3. Delete phone unbinds phone and returns updated profile
	delReq := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/api/phone", nil)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/phone status = %d, want 200, body=%s", delRec.Code, delRec.Body.String())
	}
	var afterDel ProfileResponse
	if err := json.Unmarshal(delRec.Body.Bytes(), &afterDel); err != nil {
		t.Fatal(err)
	}
	if afterDel.Phone != "" {
		t.Fatalf("DELETE /api/phone returned phone = %q, want empty", afterDel.Phone)
	}

	// Cache was invalidated for each successful write (2 emails + 3 phones + 1 delete)
	if len(userCache.invalidated) != 6 {
		t.Fatalf("userCache.invalidated = %v, want 6 invalidations", userCache.invalidated)
	}

	// 4. Error matrix for /api/email, /api/phone, and unauthenticated endpoints
	for _, tc := range []struct {
		name   string
		method string
		path   string
		token  string
		status int
	}{
		{"email unauthenticated", http.MethodPut, "/api/unauth/email", "email-wrong-type", http.StatusUnauthorized},
		{"phone unauthenticated", http.MethodPut, "/api/unauth/phone", "phone-wrong-type", http.StatusUnauthorized},
		{"delete phone unauthenticated", http.MethodDelete, "/api/unauth/phone", "", http.StatusUnauthorized},
		{"email missing header", http.MethodPut, "/api/email", "", http.StatusBadRequest},
		{"phone missing header", http.MethodPut, "/api/phone", "", http.StatusBadRequest},
		{"email wrong type", http.MethodPut, "/api/email", "email-wrong-type", http.StatusUnprocessableEntity},
		{"email wrong channel", http.MethodPut, "/api/email", "email-wrong-channel", http.StatusUnprocessableEntity},
		{"email wrong audience", http.MethodPut, "/api/email", "email-wrong-aud", http.StatusUnprocessableEntity},
		{"email invalid subject", http.MethodPut, "/api/email", "email-bad-subject", http.StatusUnprocessableEntity},
		{"email display name subject", http.MethodPut, "/api/email", "email-display-name", http.StatusUnprocessableEntity},
		{"email already bound", http.MethodPut, "/api/email", "taken-email", http.StatusConflict},
		{"phone wrong type", http.MethodPut, "/api/phone", "phone-wrong-type", http.StatusUnprocessableEntity},
		{"phone wrong channel email", http.MethodPut, "/api/phone", "phone-wrong-channel", http.StatusUnprocessableEntity},
		{"phone wrong channel totp", http.MethodPut, "/api/phone", "phone-totp-channel", http.StatusUnprocessableEntity},
		{"phone wrong audience", http.MethodPut, "/api/phone", "phone-wrong-aud", http.StatusUnprocessableEntity},
		{"phone invalid subject", http.MethodPut, "/api/phone", "phone-bad-subject", http.StatusUnprocessableEntity},
		{"phone too short", http.MethodPut, "/api/phone", "phone-short", http.StatusUnprocessableEntity},
		{"phone already bound", http.MethodPut, "/api/phone", "taken-phone", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
			if tc.token != "" {
				req.Header.Set(client.ChallengeTokenHeader, tc.token)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("%s %s status = %d, want %d, body=%s", tc.method, tc.path, rec.Code, tc.status, rec.Body.String())
			}
		})
	}
}
