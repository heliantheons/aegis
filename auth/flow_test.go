package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-json-experiment/json/jsontext"

	"github.com/heliantheons/aegis/config"
	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticate"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	pkgredis "github.com/heliantheons/common/redis"
)

func TestRespondAuthFlowHandlesPendingAndErrorOutcomes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{}

	t.Run("authorize initialized sets session cookie and redirects to login", func(t *testing.T) {
		flow := types.NewAuthFlow(&types.AuthRequest{
			AuthorizeRequestBase: types.AuthorizeRequestBase{
				ResponseType: "code",
				ClientID:     "client-1",
				RedirectURI:  "https://app.example/callback",
			},
		}, time.Minute, time.Hour)
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/authorize", nil)

		h.respondAuthorize(c, flow)
		c.Writer.WriteHeaderNow()

		if recorder.Code != http.StatusMultipleChoices || recorder.Header().Get("Location") != config.GetEndpointLogin() {
			t.Fatalf("authorize response = %d %q", recorder.Code, recorder.Header().Get("Location"))
		}
		var sessionCookie *http.Cookie
		for _, cookie := range recorder.Result().Cookies() {
			if cookie.Name == AuthSessionCookie {
				sessionCookie = cookie
			}
		}
		if sessionCookie == nil || sessionCookie.Value != flow.ID {
			t.Fatalf("session cookie = %v, want %q", sessionCookie, flow.ID)
		}
	})

	t.Run("login prerequisite pauses flow and directs to required actions", func(t *testing.T) {
		flow := types.NewAuthFlow(&types.AuthRequest{}, time.Minute, time.Hour)
		flow.SetConnectionMap(map[string]*types.ConnectionConfig{
			"google":  {Type: types.ConnTypeIDP, Strategy: []string{"redirect"}, Require: []string{"captcha"}},
			"captcha": {Type: types.ConnTypeFactor},
		})
		flow.SetConnection("google")
		flow.SetExtra(types.ExtraKeyStrategy, "redirect")
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login", nil)

		h.respondFlow(c, flow, false)
		c.Writer.WriteHeaderNow()

		location, err := url.Parse(recorder.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if recorder.Code != http.StatusMultipleChoices || location.Query().Get("actions") != "captcha" {
			t.Fatalf("prerequisite response = %d %q", recorder.Code, location)
		}
	})

	t.Run("callback identified user redirects browser to binding", func(t *testing.T) {
		flow := types.NewAuthFlow(&types.AuthRequest{}, time.Minute, time.Hour)
		flow.User = &models.UserWithDecrypted{User: models.User{OpenID: "user-1"}}
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/idps/google/callback", nil)

		h.respondFlow(c, flow, true)

		if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/binding" {
			t.Fatalf("callback identify response = %d %q", recorder.Code, recorder.Header().Get("Location"))
		}
	})

	t.Run("expired flow clears auth session cookie", func(t *testing.T) {
		flow := types.NewAuthFlow(&types.AuthRequest{}, time.Minute, time.Hour)
		expired := autherrors.NewFlowExpired("session expired")
		flow.Fail(expired)
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login", nil)

		h.respondFlowError(c, flow, expired)
		c.Writer.WriteHeaderNow()

		if recorder.Code != expired.HTTPStatus {
			t.Fatalf("expired status = %d, want %d", recorder.Code, expired.HTTPStatus)
		}
		var cleared bool
		for _, cookie := range recorder.Result().Cookies() {
			if cookie.Name == AuthSessionCookie && cookie.Value == "" && cookie.MaxAge < 0 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatal("expired flow did not clear auth session cookie")
		}
	})
}

func TestSessionCookieNames(t *testing.T) {
	if AuthSessionCookie != "auth-session" {
		t.Fatalf("AuthSessionCookie = %q, want %q", AuthSessionCookie, "auth-session")
	}
	if config.DefaultAegisSSOCookieName != "sso-token" {
		t.Fatalf("DefaultAegisSSOCookieName = %q, want %q", config.DefaultAegisSSOCookieName, "sso-token")
	}
}

func TestIDPInitiateRequestBindsParamsObject(t *testing.T) {
	gin.SetMode(gin.TestMode)

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	body := `{"connection":"staff","strategy":"password","params":{"principal":"alice@example.com","ke1":"ke1-value"}}`
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/idps", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")

	var req IDPInitiateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		t.Fatalf("ShouldBindJSON() error = %v", err)
	}
	if req.Connection != "staff" || req.Strategy != "password" {
		t.Fatalf("req = %+v", req)
	}

	var parsed struct {
		Principal string `json:"principal"`
		KE1       string `json:"ke1"`
	}
	if err := json.Unmarshal(req.Params, &parsed); err != nil {
		t.Fatalf("json.Unmarshal(req.Params) error = %v", err)
	}
	if parsed.Principal != "alice@example.com" || parsed.KE1 != "ke1-value" {
		t.Fatalf("parsed = %+v", parsed)
	}
}

type memoryFlowRedis struct {
	pkgredis.Client
	values map[string]string
}

func (r *memoryFlowRedis) Get(_ context.Context, key string) (string, error) {
	val, ok := r.values[key]
	if !ok {
		return "", pkgredis.ErrNil
	}
	return val, nil
}

func (r *memoryFlowRedis) Set(_ context.Context, key string, value any, _ time.Duration) error {
	if r.values == nil {
		r.values = make(map[string]string)
	}
	switch v := value.(type) {
	case string:
		r.values[key] = v
	case []byte:
		r.values[key] = string(v)
	default:
		return errors.New("unsupported redis value")
	}
	return nil
}

type stubInitiateProvider struct {
	conn string
	resp *idp.InitiateResponse
}

func (p *stubInitiateProvider) Type() string                     { return p.conn }
func (p *stubInitiateProvider) Prepare() *types.ConnectionConfig { return &types.ConnectionConfig{} }
func (p *stubInitiateProvider) Initiate(context.Context, *types.AuthFlow, jsontext.Value) (*idp.InitiateResponse, error) {
	return p.resp, nil
}
func (*stubInitiateProvider) Login(context.Context, *types.AuthFlow, string, ...any) (*models.TUserInfo, error) {
	return nil, errors.New("not used")
}
func (*stubInitiateProvider) Resolve(context.Context, string) (*models.TUserInfo, error) {
	return nil, errors.New("not used")
}
func (*stubInitiateProvider) FetchAdditionalInfo(context.Context, string, ...any) (*idp.AdditionalInfo, error) {
	return nil, errors.New("not used")
}

func TestIDPsReturnsJSONLocationWithout300Redirect(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const wantLocation = "https://accounts.google.com/o/oauth2/v2/auth?state=test"
	redisStub := &memoryFlowRedis{}
	manager := cache.NewManager(nil, redisStub)
	t.Cleanup(manager.Close)

	flow := types.NewAuthFlow(&types.AuthRequest{
		AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"},
	}, time.Minute, time.Hour)
	flow.ConnectionMap = map[string]*types.ConnectionConfig{
		idp.TypeGoogle: {Type: types.ConnTypeIDP, Connection: idp.TypeGoogle},
	}
	authSvc := authenticate.NewService(manager, aegisac.NewManager(manager.Redis()))
	if err := authSvc.SaveFlow(t.Context(), flow); err != nil {
		t.Fatalf("SaveFlow() error = %v", err)
	}

	registry := authenticator.NewRegistry()
	registry.Register(authenticate.NewIDPAuthenticator(&stubInitiateProvider{
		conn: idp.TypeGoogle,
		resp: &idp.InitiateResponse{Location: wantLocation},
	}))

	h := &Handler{authenticateSvc: authSvc}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/idps", strings.NewReader(`{"connection":"google"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.AddCookie(&http.Cookie{
		Name:     AuthSessionCookie,
		Value:    flow.ID,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	h.IDPs(c)

	if recorder.Code != http.StatusOK {
		t.Fatalf("POST /api/idps status = %d, want 200; body=%s", recorder.Code, recorder.Body.String())
	}
	if gotHeader := recorder.Header().Get("Location"); gotHeader != "" {
		t.Fatalf("POST /api/idps Location header = %q, want empty", gotHeader)
	}
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if body["connection"] != idp.TypeGoogle || body["location"] != wantLocation || len(body) != 2 {
		t.Fatalf("POST /api/idps body = %v, want only connection and location", body)
	}
}
