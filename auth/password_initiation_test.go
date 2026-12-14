package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-json-experiment/json/jsontext"
	"google.golang.org/grpc"

	autherrors "github.com/heliantheons/aegis/errors"
	aegisac "github.com/heliantheons/aegis/internal/accessctl"
	"github.com/heliantheons/aegis/internal/authenticate"
	"github.com/heliantheons/aegis/internal/authenticator"
	"github.com/heliantheons/aegis/internal/authenticator/idp"
	"github.com/heliantheons/aegis/internal/authenticator/idp/password"
	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/types"
	"github.com/heliantheons/aegis/internal/user"
	"github.com/heliantheons/aegis/rpc/hermes"
	pkgredis "github.com/heliantheons/common/redis"
)

type countingHermesConn struct {
	grpc.ClientConnInterface
	calls int
}

func (c *countingHermesConn) Invoke(context.Context, string, any, any, ...grpc.CallOption) error {
	c.calls++
	return errors.New("hermes should not be queried before login probe succeeds")
}

type scriptedLoginRedis struct {
	pkgredis.Client
	reply any
}

func (r *scriptedLoginRedis) Eval(context.Context, string, []string, ...any) (any, error) {
	return r.reply, nil
}

func TestPasswordAccessControlStopsBeforeProviderAndOPRF(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("failure lock returns 429 before provider lookup", func(t *testing.T) {
		hermesConn := &countingHermesConn{}
		manager := cache.NewManager(nil, &scriptedLoginRedis{reply: []any{int64(5), time.Now().UnixMilli()}})
		t.Cleanup(manager.Close)
		ac := aegisac.NewManager(manager.Redis())
		registry := authenticator.NewRegistry()
		registry.Register(authenticate.NewIDPAuthenticator(password.NewProvider(idp.TypeStaff, user.NewService(nil, hermes.New(hermesConn)), nil)))
		handler := &Handler{authenticateSvc: authenticate.NewService(manager, ac)}
		flow := types.NewAuthFlow(&types.AuthRequest{AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"}}, time.Minute, time.Hour)
		flow.SetConnection(idp.TypeStaff)
		flow.SetExtra(types.ExtraKeyStrategy, types.StrategyPassword)
		flow.ConnectionMap = map[string]*types.ConnectionConfig{
			idp.TypeStaff: {Type: types.ConnTypeIDP, Connection: idp.TypeStaff, Strategy: []string{types.StrategyPassword}},
		}

		_, err := handler.authenticateSvc.Initiate(t.Context(), flow, jsontext.Value(`{"principal":"alice@example.com","ke1":"test-ke1"}`))
		if !autherrors.Is(err, autherrors.CodeRateLimited) || hermesConn.calls != 0 {
			t.Fatalf("password initialization error=%v, hermes calls=%d, want 429 before lookup and OPRF", err, hermesConn.calls)
		}
		if autherrors.Resolve(nil, err).HTTPStatus != http.StatusTooManyRequests {
			t.Fatal("initialization did not retain rate limit status")
		}

		flow.SetExtra(types.ExtraKeyStrategy, "")
		_, err = handler.authenticateSvc.Initiate(t.Context(), flow, jsontext.Value(`{"principal":"alice@example.com","ke1":"test-ke1"}`))
		if !autherrors.Is(err, autherrors.CodeInvalidRequest) || hermesConn.calls != 0 {
			t.Fatalf("missing strategy error=%v, hermes calls=%d, want 400", err, hermesConn.calls)
		}
	})

	t.Run("captcha threshold returns ErrCaptchaRequired and guides flow to actions=captcha", func(t *testing.T) {
		hermesConn := &countingHermesConn{}
		manager := cache.NewManager(nil, &scriptedLoginRedis{reply: []any{int64(3), int64(0)}})
		t.Cleanup(manager.Close)
		ac := aegisac.NewManager(manager.Redis())
		registry := authenticator.NewRegistry()
		registry.Register(authenticate.NewIDPAuthenticator(password.NewProvider(idp.TypeStaff, user.NewService(nil, hermes.New(hermesConn)), nil)))
		handler := &Handler{authenticateSvc: authenticate.NewService(manager, ac)}
		flow := types.NewAuthFlow(&types.AuthRequest{AuthorizeRequestBase: types.AuthorizeRequestBase{ClientID: "pallas"}}, time.Minute, time.Hour)
		flow.SetConnection(idp.TypeStaff)
		flow.SetExtra(types.ExtraKeyStrategy, types.StrategyPassword)
		flow.ConnectionMap = map[string]*types.ConnectionConfig{
			idp.TypeStaff: {Type: types.ConnTypeIDP, Connection: idp.TypeStaff, Strategy: []string{types.StrategyPassword}},
		}

		_, err := handler.authenticateSvc.Initiate(t.Context(), flow, jsontext.Value(`{"principal":"alice@example.com","ke1":"test-ke1"}`))
		if !errors.Is(err, aegisac.ErrCaptchaRequired) || hermesConn.calls != 0 {
			t.Fatalf("password initialization error=%v, hermes calls=%d, want ErrCaptchaRequired before lookup", err, hermesConn.calls)
		}

		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/idps", nil)
		handler.respondFlow(c, flow, false)
		c.Writer.WriteHeaderNow()

		location, parseErr := url.Parse(recorder.Header().Get("Location"))
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if recorder.Code != http.StatusMultipleChoices || location.Query().Get("actions") != types.ConnCaptcha {
			t.Fatalf("captcha response = %d %q, want 300 with actions=captcha", recorder.Code, location)
		}
	})
}
