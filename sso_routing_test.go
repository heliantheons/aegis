package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	aegisservice "github.com/heliantheons/aegis-go/service"
	"github.com/heliantheons/aegis-go/utilities/key"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	"github.com/heliantheons/aegis/internal/authorize"
	"github.com/heliantheons/aegis/internal/cache"
	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/internal/token"
	"github.com/heliantheons/aegis/rpc/hermes"
	baseconfig "github.com/heliantheons/common/config"
)

// Exercise the production providers, cache and public-key resolver, not a replacement key router.
type ssoRoutingHermesConn struct {
	grpc.ClientConnInterface
	applications []string
	services     []string
}

func (c *ssoRoutingHermesConn) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	switch method {
	case hermesv1.ProvisionService_GetApplication_FullMethodName:
		request, ok := args.(*hermesv1.GetApplicationRequest)
		if !ok {
			return fmt.Errorf("unexpected application request %T", args)
		}
		c.applications = append(c.applications, request.AppId)
		if request.AppId != "aegis" {
			return fmt.Errorf("unexpected application lookup %q", request.AppId)
		}
		app, ok := reply.(*hermesv1.Application)
		if !ok {
			return fmt.Errorf("unexpected application response %T", reply)
		}
		app.AppId, app.DomainId = request.AppId, "platform"
	case hermesv1.ProvisionService_GetDomain_FullMethodName:
		request, ok := args.(*hermesv1.GetDomainRequest)
		if !ok {
			return fmt.Errorf("unexpected domain request %T", args)
		}
		if request.DomainId != "platform" {
			return fmt.Errorf("unexpected domain lookup %q", request.DomainId)
		}
		domain, ok := reply.(*hermesv1.Domain)
		if !ok {
			return fmt.Errorf("unexpected domain response %T", reply)
		}
		domain.DomainId = request.DomainId
	case hermesv1.ProvisionService_GetService_FullMethodName:
		request, ok := args.(*hermesv1.GetServiceRequest)
		if !ok {
			return fmt.Errorf("unexpected service request %T", args)
		}
		c.services = append(c.services, request.ServiceId)
		if request.ServiceId != "aegis" {
			return fmt.Errorf("unexpected service lookup %q", request.ServiceId)
		}
		svc, ok := reply.(*hermesv1.Service)
		if !ok {
			return fmt.Errorf("unexpected service response %T", reply)
		}
		svc.ServiceId, svc.DomainId = request.ServiceId, "platform"
	case hermesv1.KeyService_GetKeys_FullMethodName:
		request, ok := args.(*hermesv1.GetKeysRequest)
		if !ok {
			return fmt.Errorf("unexpected key request %T", args)
		}
		keys, ok := reply.(*hermesv1.KeySet)
		if !ok {
			return fmt.Errorf("unexpected key response %T", reply)
		}
		switch request.OwnerType {
		case "application": // This fixture does not need a client authentication seed.
		case "domain":
			keys.Keys = [][]byte{bytes.Repeat([]byte{0x11}, 48)}
		case "service":
			keys.Keys = [][]byte{bytes.Repeat([]byte{0x22}, 48)}
		default:
			return fmt.Errorf("unexpected key owner %q", request.OwnerType)
		}
	default:
		return fmt.Errorf("unexpected RPC %s", method)
	}
	return nil
}

func TestUnifiedSSOAndSATKeyRouting(t *testing.T) {
	// Configuration is process-global; keep this test and its subtests sequential.
	directory := t.TempDir()
	ssoSeed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 48))
	configText := fmt.Sprintf("[aegis]\nendpoint = 'https://issuer.example'\n[sso]\nmaster-key = '%s'\n", ssoSeed)
	if err := os.WriteFile(filepath.Join(directory, "config.toml"), []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(directory)
	baseconfig.LoadAegis()

	ctx := t.Context()
	conn := &ssoRoutingHermesConn{}
	hermesClient := hermes.New(conn)
	cm := cache.NewManager(hermesClient, nil)
	t.Cleanup(cm.Close)
	domainSign, domainVerify, serviceKey, appVerify := initKeyProviders(cm)

	for _, order := range []string{"SSO first", "SAT first"} {
		t.Run(order, func(t *testing.T) {
			svc := token.NewService(cm, domainSign, domainVerify, serviceKey, appVerify)
			sso := tokendef.NewClaimsBuilder().Issuer(token.SSOIssuer).ClientID(token.SSOClientID).
				Audience(token.SSOAudience).ExpiresIn(time.Hour).
				Build(token.NewSSOTokenBuilder().Identity("platform", "open_123"))
			sat := tokendef.NewClaimsBuilder().Issuer(svc.GetIssuer()).ClientID("aegis").
				Audience("keryx").ExpiresIn(2 * time.Minute).Build(tokendef.NewServiceAccessTokenBuilder())
			inputs := []tokendef.Token{sso, sat}
			if order == "SAT first" {
				inputs = []tokendef.Token{sat, sso}
			}
			for _, input := range inputs {
				raw, err := svc.Issue(ctx, input)
				if err != nil {
					t.Fatalf("Issue(%s) error = %v", input.Type(), err)
				}
				parsed, err := svc.Verify(ctx, raw)
				if err != nil || parsed.Type() != input.Type() {
					t.Fatalf("Verify(%s) = %v, %v", input.Type(), parsed, err)
				}
				if parsedSSO, ok := parsed.(*token.SSOToken); ok {
					if parsedSSO.ClientID() != "sso" || parsedSSO.GetOpenID("platform") != "open_123" || !strings.HasPrefix(parsedSSO.Subject(), "v4.local.") {
						t.Fatalf("SSO identity or decrypted payload does not match input")
					}
				} else {
					// Keryx verifies the SAT with the same domain keys exposed by /api/pubkeys.
					publicKeys, err := authorize.NewService(cm, hermesClient, nil, svc, nil, time.Minute).GetPublicKey(ctx, "aegis")
					if err != nil {
						t.Fatalf("GetPublicKey(aegis) error = %v", err)
					}
					pub, err := base64.StdEncoding.DecodeString(publicKeys.Main.PublicKey)
					if err != nil {
						t.Fatal(err)
					}
					consumer := aegisservice.NewDecryptor("keryx", nil, key.SingleOf(func(context.Context, string) ([]byte, error) { return pub, nil }))
					if _, err := consumer.Interpret(ctx, raw); err != nil {
						t.Fatalf("Keryx Interpret(SAT) error = %v", err)
					}
				}
			}

			// audience=aegis is also a regular service lookup, not the SSO encryption key.
			uat := tokendef.NewClaimsBuilder().Issuer(svc.GetIssuer()).ClientID("aegis").
				Audience("aegis").ExpiresIn(time.Hour).Build(tokendef.NewUserAccessTokenBuilder().OpenID("u_42"))
			raw, err := svc.Issue(ctx, uat)
			if err != nil {
				t.Fatalf("Issue(UAT) error = %v", err)
			}
			parsed, err := svc.Verify(ctx, raw)
			if err != nil {
				t.Fatalf("Verify(UAT) error = %v", err)
			}
			if parsedUAT, ok := parsed.(*tokendef.UserAccessToken); !ok || parsedUAT.OpenID() != "u_42" {
				t.Fatalf("Verify(UAT) = %v, want u_42", parsed)
			}
		})
	}

	t.Run("legacy aegis SSO cookie is rejected without fallback", func(t *testing.T) {
		keys, err := cm.GetSSOKeys()
		if err != nil {
			t.Fatal(err)
		}
		legacy := tokendef.NewClaimsBuilder().Issuer("aegis").ClientID("aegis").Audience("aegis").
			ExpiresIn(time.Hour).Build(token.NewSSOTokenBuilder().Identity("platform", "open_123"))
		wire, err := tokendef.Build(legacy)
		if err != nil {
			t.Fatal(err)
		}
		legacySSO, ok := legacy.(*token.SSOToken)
		if !ok {
			t.Fatalf("legacy token type = %T, want *SSOToken", legacy)
		}
		payload, err := legacySSO.MarshalIdentities()
		if err != nil {
			t.Fatal(err)
		}
		encryptor := token.NewEncryptor(key.SingleOf(func(context.Context, string) ([]byte, error) { return keys.Main.SecretKey, nil }), "aegis")
		encryptedSub, err := encryptor.Encrypt(ctx, payload)
		if err != nil {
			t.Fatal(err)
		}
		wire.SetSubject(encryptedSub)
		signer := token.NewSigner(key.SingleOf(func(context.Context, string) ([]byte, error) { return keys.Main.PrivateKey, nil }), "aegis")
		raw, err := signer.Sign(ctx, wire)
		if err != nil {
			t.Fatal(err)
		}
		svc := token.NewService(cm, domainSign, domainVerify, serviceKey, appVerify)
		if _, err := svc.Verify(ctx, raw); err == nil {
			t.Fatal("legacy SSO token unexpectedly verified with domain keys")
		}
	})

	for _, id := range conn.applications {
		if id != "aegis" {
			t.Fatalf("Hermes application lookup = %q, want aegis", id)
		}
	}
	if len(conn.applications) == 0 || len(conn.services) == 0 {
		t.Fatal("regular aegis client/service did not use Hermes key resolution")
	}
}
