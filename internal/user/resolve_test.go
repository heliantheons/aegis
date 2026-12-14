package user

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
)

type resolveLookupStub struct {
	grpc.ClientConnInterface
	byIdentityErr  error
	byIdentityList []*hermesv1.UserIdentity
	byOpenID       map[string]*hermesv1.DecryptedUser
	byOpenIDErr    error
	byEmail        map[string]*hermesv1.DecryptedUser
	byPhone        map[string]*hermesv1.DecryptedUser
	userIdentities map[string][]*hermesv1.UserIdentity

	calls       int
	lookupEmail string
	lookupPhone string
}

func (s *resolveLookupStub) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	s.calls++
	replyMsg, ok := reply.(proto.Message)
	if !ok {
		return errors.New("unexpected reply type")
	}

	switch method {
	case hermesv1.UserService_GetIdentitiesByIdentity_FullMethodName:
		if s.byIdentityErr != nil {
			return s.byIdentityErr
		}
		if len(s.byIdentityList) > 0 {
			proto.Merge(replyMsg, &hermesv1.IdentityList{Identities: s.byIdentityList})
		}
		return nil

	case hermesv1.UserService_GetDecryptedUser_FullMethodName:
		if s.byOpenIDErr != nil {
			return s.byOpenIDErr
		}
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return errors.New("unexpected openid lookup request")
		}
		if u, found := s.byOpenID[req.GetOpenid()]; found {
			proto.Merge(replyMsg, proto.CloneOf(u))
			return nil
		}
		return status.Error(codes.NotFound, "user not found")

	case hermesv1.UserService_GetByEmail_FullMethodName:
		req, ok := args.(*hermesv1.GetByEmailRequest)
		if !ok {
			return errors.New("unexpected email lookup request")
		}
		s.lookupEmail = req.GetEmail()
		if u, found := s.byEmail[req.GetEmail()]; found {
			proto.Merge(replyMsg, proto.CloneOf(u))
			return nil
		}
		return status.Error(codes.NotFound, "user not found")

	case hermesv1.UserService_GetByPhonePlain_FullMethodName:
		req, ok := args.(*hermesv1.GetByPhonePlainRequest)
		if !ok {
			return errors.New("unexpected phone lookup request")
		}
		s.lookupPhone = req.GetPhone()
		if u, found := s.byPhone[req.GetPhone()]; found {
			proto.Merge(replyMsg, proto.CloneOf(u))
			return nil
		}
		return status.Error(codes.NotFound, "user not found")

	case hermesv1.UserService_GetIdentities_FullMethodName:
		req, ok := args.(*hermesv1.OpenIDRequest)
		if !ok {
			return errors.New("unexpected identities lookup request")
		}
		if list, found := s.userIdentities[req.GetOpenid()]; found {
			proto.Merge(replyMsg, &hermesv1.IdentityList{Identities: list})
		}
		return nil

	default:
		return errors.New("unexpected lookup: " + method)
	}
}

func TestNormalizePrincipal(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ input, want string }{
		{" Alice@Example.COM ", "Alice@Example.COM"},
		{" UserName ", "UserName"},
		{"   ", ""},
	} {
		if got := NormalizePrincipal(tt.input); got != tt.want {
			t.Fatalf("NormalizePrincipal(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestResolveByPrincipal(t *testing.T) {
	t.Parallel()

	t.Run("empty principal returns NotFound without RPC", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{}
		svc := NewService(nil, hermes.New(stub))
		_, err := svc.ResolveByPrincipal(t.Context(), "   ")
		if !errs.IsKind(err, errs.KindNotFound) || stub.calls != 0 {
			t.Fatalf("err=%v, calls=%d, want NotFound with 0 calls", err, stub.calls)
		}
	})

	t.Run("upstream outage on OpenID stops immediately", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{byOpenIDErr: status.Error(codes.Unavailable, "hermes outage")}
		svc := NewService(nil, hermes.New(stub))
		_, err := svc.ResolveByPrincipal(t.Context(), "alice@example.com")
		if !errs.IsKind(err, errs.KindUnavailable) || stub.calls != 1 {
			t.Fatalf("err=%v, calls=%d, want KindUnavailable with 1 call", err, stub.calls)
		}
	})

	t.Run("resolves by email preserving case", func(t *testing.T) {
		t.Parallel()
		const email = "Alice@Example.COM"
		stub := &resolveLookupStub{
			byEmail: map[string]*hermesv1.DecryptedUser{
				email: {User: &hermesv1.User{Openid: "u-1"}},
			},
		}
		svc := NewService(nil, hermes.New(stub))
		u, err := svc.ResolveByPrincipal(t.Context(), " "+email+" ")
		if err != nil {
			t.Fatalf("ResolveByPrincipal() error = %v", err)
		}
		if u.OpenID != "u-1" || stub.lookupEmail != email || stub.calls != 2 {
			t.Fatalf("u=%v, lookupEmail=%q, calls=%d", u, stub.lookupEmail, stub.calls)
		}
	})

	t.Run("resolves by phone and skips email lookup", func(t *testing.T) {
		t.Parallel()
		const phone = "+8613800138000"
		stub := &resolveLookupStub{
			byPhone: map[string]*hermesv1.DecryptedUser{
				phone: {User: &hermesv1.User{Openid: "u-2"}, Phone: phone},
			},
		}
		svc := NewService(nil, hermes.New(stub))
		u, err := svc.ResolveByPrincipal(t.Context(), phone)
		if err != nil {
			t.Fatalf("ResolveByPrincipal() error = %v", err)
		}
		if u.OpenID != "u-2" || stub.lookupPhone != phone || stub.calls != 2 {
			t.Fatalf("u=%v, lookupPhone=%q, calls=%d", u, stub.lookupPhone, stub.calls)
		}
	})

	t.Run("malformed email does not trigger email lookup", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{}
		svc := NewService(nil, hermes.New(stub))
		_, err := svc.ResolveByPrincipal(t.Context(), "Alice <alice@example.com>")
		if !errs.IsKind(err, errs.KindNotFound) || stub.calls != 1 {
			t.Fatalf("err=%v, calls=%d, want NotFound with only OpenID lookup", err, stub.calls)
		}
	})
}

func TestResolveIdentity(t *testing.T) {
	t.Parallel()

	t.Run("outage does not become unknown user", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{byIdentityErr: status.Error(codes.Unavailable, "private outage")}
		svc := NewService(nil, hermes.New(stub))
		_, _, err := svc.ResolveIdentity(t.Context(), "staff", "alice@example.com")
		if !errs.IsKind(err, errs.KindUnavailable) || stub.calls != 1 {
			t.Fatalf("identity outage became not found: %v, calls=%d", err, stub.calls)
		}
	})

	t.Run("missing user is classified NotFound", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{}
		svc := NewService(nil, hermes.New(stub))
		_, _, err := svc.ResolveIdentity(t.Context(), "staff", "alice@example.com")
		if !errs.IsKind(err, errs.KindNotFound) || stub.calls != 3 {
			t.Fatalf("identity lookup error=%v, calls=%d, want three missing identity lookups", err, stub.calls)
		}
	})

	t.Run("preserves email case and returns matching IDP identity", func(t *testing.T) {
		t.Parallel()
		const email = "Alice@Example.COM"
		stub := &resolveLookupStub{
			byEmail: map[string]*hermesv1.DecryptedUser{
				email: {User: &hermesv1.User{Openid: "u-1"}},
			},
			userIdentities: map[string][]*hermesv1.UserIdentity{
				"u-1": {{Openid: "u-1", Idp: "staff", TOpenid: "staff-1"}},
			},
		}
		svc := NewService(nil, hermes.New(stub))
		u, id, err := svc.ResolveIdentity(t.Context(), "staff", " "+email+" ")
		if err != nil {
			t.Fatalf("ResolveIdentity() error = %v", err)
		}
		if stub.lookupEmail != email {
			t.Fatalf("Hermes received email %q, want %q", stub.lookupEmail, email)
		}
		if u.OpenID != "u-1" || id.TOpenID != "staff-1" {
			t.Fatalf("got user=%q identity=%q, want u-1 / staff-1", u.OpenID, id.TOpenID)
		}
	})

	t.Run("user without requested IDP identity returns NotFound", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{
			byEmail: map[string]*hermesv1.DecryptedUser{
				"alice@example.com": {User: &hermesv1.User{Openid: "u-1"}},
			},
			userIdentities: map[string][]*hermesv1.UserIdentity{
				"u-1": {{Openid: "u-1", Idp: "user", TOpenid: "user-1"}},
			},
		}
		svc := NewService(nil, hermes.New(stub))
		_, _, err := svc.ResolveIdentity(t.Context(), "staff", "alice@example.com")
		if !errs.IsKind(err, errs.KindNotFound) {
			t.Fatalf("err=%v, want KindNotFound", err)
		}
	})

	t.Run("resolves directly by identity tag", func(t *testing.T) {
		t.Parallel()
		stub := &resolveLookupStub{
			byIdentityList: []*hermesv1.UserIdentity{
				{Openid: "u-9", Idp: "user", TOpenid: "alice"},
			},
			byOpenID: map[string]*hermesv1.DecryptedUser{
				"u-9": {User: &hermesv1.User{Openid: "u-9"}},
			},
		}
		svc := NewService(nil, hermes.New(stub))
		u, id, err := svc.ResolveIdentity(t.Context(), "user", "alice")
		if err != nil {
			t.Fatalf("ResolveIdentity() error = %v", err)
		}
		if u.OpenID != "u-9" || id.TOpenID != "alice" || stub.calls != 2 {
			t.Fatalf("got user=%q identity=%q calls=%d", u.OpenID, id.TOpenID, stub.calls)
		}
	})
}
