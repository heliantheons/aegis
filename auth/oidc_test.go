package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/heliantheons/aegis/config"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/provision"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/models"
	"github.com/heliantheons/aegis/rpc/hermes"
)

func standardAuthorizationQuery() url.Values {
	return url.Values{
		"client_id":             {"atlas"},
		"redirect_uri":          {"https://atlas.example/callback?tenant=one"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"state + / ?"},
		"nonce":                 {"nonce"},
		"code_challenge":        {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		"code_challenge_method": {"S256"},
	}
}

func authorizeFormContext(form url.Values) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/authorize?client_id=attacker&redirect_uri=https://evil.example", strings.NewReader(form.Encode()))
	c.Request.Header.Set("Content-Type", gin.MIMEPOSTForm)
	return c
}

func TestBindAuthorizeBodyParameters(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		name    string
		change  func(url.Values)
		wantErr bool
	}{
		{name: "standard request"},
		{name: "space delimited parameters", change: func(q url.Values) {
			q.Set("scope", "  openid\tprofile\nemail ")
			q.Set("prompt", " login ")
		}},
		{name: "multi audience extension", change: func(q url.Values) {
			q.Set("audiences", `{"iris":{"scope":"openid profile"},"hermes":{"scope":"read"}}`)
		}},
		{name: "missing client", change: func(q url.Values) { q.Del("client_id") }, wantErr: true},
		{name: "empty client", change: func(q url.Values) { q.Set("client_id", "") }, wantErr: true},
		{name: "missing redirect", change: func(q url.Values) { q.Del("redirect_uri") }, wantErr: true},
		{name: "empty redirect", change: func(q url.Values) { q.Set("redirect_uri", "") }, wantErr: true},
		{name: "missing response type", change: func(q url.Values) { q.Del("response_type") }, wantErr: true},
		{name: "empty response type", change: func(q url.Values) { q.Set("response_type", "") }, wantErr: true},
		{name: "repeated state", change: func(q url.Values) { q.Add("state", "attacker") }, wantErr: true},
		{name: "repeated redirect", change: func(q url.Values) { q.Add("redirect_uri", "https://evil.example") }, wantErr: true},
		{name: "repeated extension", change: func(q url.Values) {
			q.Add("resource", "one")
			q.Add("resource", "two")
		}, wantErr: true},
		{name: "invalid audience object", change: func(q url.Values) { q.Set("audiences", `[]`) }, wantErr: true},
		{name: "empty audience object", change: func(q url.Values) { q.Set("audiences", `{}`) }, wantErr: true},
		{name: "null audience object", change: func(q url.Values) { q.Set("audiences", `null`) }, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q := standardAuthorizationQuery()
			q.Set("prompt", "login")
			q.Set("login_hint", "user@example.com")
			if tt.change != nil {
				tt.change(q)
			}
			var req types.AuthRequest
			err := bindAuthorizeBody(authorizeFormContext(q), &req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("authorization binding error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			want := types.AuthorizeRequestBase{
				ResponseType:        "code",
				ClientID:            "atlas",
				RedirectURI:         "https://atlas.example/callback?tenant=one",
				CodeChallenge:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				CodeChallengeMethod: "S256",
				State:               "state + / ?",
				Scope:               []string{"openid", "profile", "email"},
				Prompt:              []string{"login"},
				Nonce:               "nonce",
				LoginHint:           "user@example.com",
			}
			if !reflect.DeepEqual(req.AuthorizeRequestBase, want) {
				t.Fatalf("bound standard request = %+v, want %+v", req.AuthorizeRequestBase, want)
			}
			if audience := req.Audiences["iris"]; q.Has("audiences") && (audience == nil || audience.Scope != "openid profile") {
				t.Fatalf("audiences = %+v", req.Audiences)
			}
		})
	}
}

func TestAuthorizationBodyDecodersIgnoreQueryAndRoundTrip(t *testing.T) {
	gin.SetMode(gin.TestMode)
	query := standardAuthorizationQuery()
	query.Set("audience", "iris")
	query.Set("prompt", "login")
	query.Set("login_hint", "user@example.com")
	query.Set("resource", "https://api.example/resource?tenant=one&name=a+b")
	query.Set("custom_parameter", "custom + / ?")

	var req types.AuthRequest
	if err := bindAuthorizeBody(authorizeFormContext(query), &req); err != nil {
		t.Fatalf("form decoder error = %v", err)
	}
	wantParams := map[string]any{
		"resource":         query.Get("resource"),
		"custom_parameter": "custom + / ?",
	}
	if !reflect.DeepEqual(req.Params, wantParams) {
		t.Fatalf("body parameters = %+v", req.Params)
	}
	flowJSON, err := json.Marshal(types.AuthFlow{Request: &req})
	if err != nil {
		t.Fatal(err)
	}
	var flow types.AuthFlow
	if err := json.Unmarshal(flowJSON, &flow); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(flow.Request, &req) {
		t.Fatalf("stored request = %+v, want %+v", flow.Request, req)
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []struct {
		contentType string
		value       string
	}{{gin.MIMEJSON, string(encoded)}, {gin.MIMEPOSTForm, query.Encode()}} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/authorize?client_id=attacker&redirect_uri=https://evil.example", strings.NewReader(body.value))
		c.Request.Header.Set("Content-Type", body.contentType)
		var bound types.AuthRequest
		if err := bindAuthorizeBody(c, &bound); err != nil || !reflect.DeepEqual(bound, req) {
			t.Fatalf("%s body decoder = %+v, error = %v", body.contentType, bound, err)
		}
	}
}

func TestValidateStandardAuthorizationParameters(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		name    string
		change  func(*types.AuthRequest)
		wantErr bool
	}{
		{name: "code with S256"},
		{name: "login prompt", change: func(r *types.AuthRequest) { r.Prompt = []string{"login"} }},
		{name: "silent prompt rejected", change: func(r *types.AuthRequest) { r.Prompt = []string{"none"} }, wantErr: true},
		{name: "consent prompt rejected", change: func(r *types.AuthRequest) { r.Prompt = []string{"consent"} }, wantErr: true},
		{name: "hybrid response", change: func(r *types.AuthRequest) { r.ResponseType = "code id_token" }, wantErr: true},
		{name: "implicit response", change: func(r *types.AuthRequest) { r.ResponseType = "token" }, wantErr: true},
		{name: "empty response", change: func(r *types.AuthRequest) { r.ResponseType = "" }, wantErr: true},
		{name: "plain challenge", change: func(r *types.AuthRequest) { r.CodeChallengeMethod = "plain" }, wantErr: true},
		{name: "short challenge", change: func(r *types.AuthRequest) { r.CodeChallenge = "abc" }, wantErr: true},
		{name: "unknown prompt", change: func(r *types.AuthRequest) { r.Prompt = []string{"select_account"} }, wantErr: true},
		{name: "duplicate prompt", change: func(r *types.AuthRequest) { r.Prompt = []string{"login", "login"} }, wantErr: true},
		{name: "null audience", change: func(r *types.AuthRequest) {
			r.Audience = ""
			r.Audiences = map[string]*types.RequestAudienceScope{"iris": nil}
		}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var req types.AuthRequest
			if err := bindAuthorizeBody(authorizeFormContext(standardAuthorizationQuery()), &req); err != nil {
				t.Fatal(err)
			}
			req.Audience = "iris"
			if tt.change != nil {
				tt.change(&req)
			}
			if err := validateAuthorizeRequest(&req); (err != nil) != tt.wantErr {
				t.Fatalf("validateAuthorizeRequest() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAuthorizationRedirectMustMatchRegistrationExactly(t *testing.T) {
	t.Parallel()
	registered := `["https://client.example/callback?tenant=one"]`
	app := &models.Application{AllowedRedirectURIs: &registered}
	for _, tt := range []struct {
		uri  string
		want bool
	}{
		{"https://client.example/callback?tenant=one", true},
		{"https://client.example/callback/?tenant=one", false},
		{"https://CLIENT.example/callback?tenant=one", false},
		{"https://client.example/callback?tenant=one#fragment", false},
		{"https://client.example/callback?tenant=two", false},
		{"https://client.example.evil/callback?tenant=one", false},
	} {
		if got := validAuthorizationRedirect(app, tt.uri); got != tt.want {
			t.Errorf("validAuthorizationRedirect(%q) = %v, want %v", tt.uri, got, tt.want)
		}
	}
}

type authorizationRegistry struct {
	grpc.ClientConnInterface
	lookups   int
	reject    bool
	lookupErr error
}

func (r *authorizationRegistry) Invoke(_ context.Context, method string, _ any, reply any, _ ...grpc.CallOption) error {
	switch method {
	case hermesv1.ProvisionService_GetApplication_FullMethodName:
		r.lookups++
		if r.lookupErr != nil {
			return r.lookupErr
		}
		if r.reject {
			return status.Error(codes.NotFound, "application not registered")
		}
		application, ok := reply.(*hermesv1.Application)
		if !ok {
			return errors.New("unexpected application response type")
		}
		application.AppId = "atlas"
		application.AllowedRedirectUris = []string{standardAuthorizationQuery().Get("redirect_uri")}
		return nil
	case hermesv1.ResourceService_GetApplicationServiceRelations_FullMethodName:
		return nil
	case hermesv1.ProvisionService_GetService_FullMethodName:
		service, ok := reply.(*hermesv1.Service)
		if !ok {
			return errors.New("unexpected service response type")
		}
		service.ServiceId = "iris"
		return nil
	case hermesv1.KeyService_GetKeys_FullMethodName:
		return nil
	default:
		return errors.New("unexpected authorization registry request: " + method)
	}
}

func authorizationHandler(t *testing.T, registry *authorizationRegistry) *Handler {
	t.Helper()
	manager := cache.NewManager(hermes.New(registry), nil)
	t.Cleanup(manager.Close)
	return &Handler{provisionSvc: provision.NewService(manager)}
}

func TestAuthorizePostErrorsValidateBeforeRegistryAndReturnJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		name       string
		change     func(url.Values)
		reject     bool
		lookupErr  error
		malformed  bool
		lookup     bool
		wantStatus int
		wantError  string
	}{
		{name: "unauthorized audience returns JSON forbidden", lookup: true, wantStatus: http.StatusForbidden, wantError: "access_denied"},
		{name: "unregistered redirect", change: func(q url.Values) { q.Set("redirect_uri", "https://evil.example/callback") }, lookup: true, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "unknown client", reject: true, lookup: true, wantStatus: http.StatusBadRequest, wantError: "client_not_found"},
		{name: "upstream unavailable returns redacted 503", lookupErr: status.Error(codes.Unavailable, "private hermes outage"), lookup: true, wantStatus: http.StatusServiceUnavailable, wantError: "server_error"},
		{name: "duplicate client", change: func(q url.Values) { q.Add("client_id", "other") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "duplicate redirect", change: func(q url.Values) { q.Add("redirect_uri", "https://evil.example/callback") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "duplicate state", change: func(q url.Values) { q.Add("state", "duplicate") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "missing client", change: func(q url.Values) { q.Del("client_id") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "empty client", change: func(q url.Values) { q.Set("client_id", "") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "missing redirect", change: func(q url.Values) { q.Del("redirect_uri") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "empty redirect", change: func(q url.Values) { q.Set("redirect_uri", "") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "missing response type", change: func(q url.Values) { q.Del("response_type") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "empty response type", change: func(q url.Values) { q.Set("response_type", "") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "invalid audiences", change: func(q url.Values) { q.Set("audiences", "[]") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "unsupported response type", change: func(q url.Values) { q.Set("response_type", "token") }, wantStatus: http.StatusBadRequest, wantError: "unsupported_response_type"},
		{name: "invalid code challenge", change: func(q url.Values) { q.Set("code_challenge", "bad") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "unsupported prompt", change: func(q url.Values) { q.Set("prompt", "none") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "fragment redirect", change: func(q url.Values) { q.Set("redirect_uri", "https://atlas.example/callback#frag") }, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		{name: "malformed form body", malformed: true, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			registry := &authorizationRegistry{reject: tt.reject, lookupErr: tt.lookupErr}
			h := authorizationHandler(t, registry)
			form := standardAuthorizationQuery()
			form.Set("audience", "iris")
			if tt.change != nil {
				tt.change(form)
			}
			body := form.Encode()
			if tt.malformed {
				body += "&invalid=%zz"
			}
			request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/authorize?client_id=attacker&redirect_uri=https://evil.example", strings.NewReader(body))
			request.Header.Set("Content-Type", gin.MIMEPOSTForm)
			recorder := httptest.NewRecorder()
			router := gin.New()
			router.POST("/api/authorize", h.Authorize)
			router.ServeHTTP(recorder, request)
			if (registry.lookups > 0) != tt.lookup {
				t.Fatalf("registry lookups = %d, want lookup %v", registry.lookups, tt.lookup)
			}
			if strings.Contains(recorder.Body.String(), "private hermes outage") {
				t.Fatalf("authorize leaked upstream detail: %s", recorder.Body.String())
			}
			if recorder.Code != tt.wantStatus || recorder.Header().Get("Location") != "" || !strings.Contains(recorder.Body.String(), `"error":"`+tt.wantError+`"`) {
				t.Fatalf("response = %d %q %s, want status %d error %q", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String(), tt.wantStatus, tt.wantError)
			}
		})
	}
}

func TestAuthorizationBodyBindingErrorsStopBeforeRegistry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		contentType string
		body        string
	}{
		{gin.MIMEJSON, `{"client_id":"atlas","redirect_uri":"https://evil.example/callback","response_type":`},
		{gin.MIMEPOSTForm, "client_id=atlas&redirect_uri=https%3A%2F%2Fevil.example%2Fcallback&audiences=[]"},
		{"text/plain", standardAuthorizationQuery().Encode()},
	} {
		registry := &authorizationRegistry{}
		h := authorizationHandler(t, registry)
		request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/authorize?"+standardAuthorizationQuery().Encode(), strings.NewReader(tt.body))
		request.Header.Set("Content-Type", tt.contentType)
		recorder := httptest.NewRecorder()
		router := gin.New()
		router.POST("/api/authorize", h.Authorize)
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest || recorder.Header().Get("Location") != "" || registry.lookups != 0 {
			t.Fatalf("%s body error = %d %q, registry lookups = %d, want 0", tt.contentType, recorder.Code, recorder.Header().Get("Location"), registry.lookups)
		}
	}
}

func TestDiscoveryMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/discovery", (&Handler{}).Discovery)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/discovery", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", recorder.Code)
	}
	var metadata map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	issuer := config.GetIssuer()
	if metadata["issuer"] != issuer || metadata["authorization_endpoint"] != config.GetEndpoint()+"/authorize" || metadata["jwks_uri"] != issuer+"/jwks" || metadata["userinfo_endpoint"] != issuer+"/profile" {
		t.Fatalf("discovery metadata = %v", metadata)
	}
}

func TestAuthorizationCodeRedirectPreservesRegisteredQueryAndState(t *testing.T) {
	t.Parallel()
	location := buildAuthCodeRedirectURL("https://client.example/callback?tenant=one", &types.AuthorizationCode{Code: "code + / ?", State: "state + / ?"})
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("tenant") != "one" || u.Query().Get("code") != "code + / ?" || u.Query().Get("state") != "state + / ?" {
		t.Fatalf("callback query = %v", u.Query())
	}
}
