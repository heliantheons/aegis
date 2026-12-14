package idp

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
	"github.com/heliantheons/aegis/rpc/hermes"
	"github.com/heliantheons/common/errs"
)

type identityLookupStub struct {
	grpc.ClientConnInterface
	err         error
	calls       int
	lookupEmail string
}

func (s *identityLookupStub) Invoke(_ context.Context, method string, args, _ any, _ ...grpc.CallOption) error {
	s.calls++
	if method == hermesv1.UserService_GetIdentitiesByIdentity_FullMethodName {
		return s.err
	}
	if method == hermesv1.UserService_GetByEmail_FullMethodName {
		req, ok := args.(*hermesv1.GetByEmailRequest)
		if !ok {
			return errors.New("unexpected email lookup request")
		}
		s.lookupEmail = req.GetEmail()
	}
	if method == hermesv1.UserService_GetDecryptedUser_FullMethodName || method == hermesv1.UserService_GetByEmail_FullMethodName {
		return status.Error(codes.NotFound, "user not found")
	}
	return errors.New("unexpected lookup")
}

func TestIdentityLookupOutageDoesNotBecomeUnknownUser(t *testing.T) {
	t.Parallel()
	stub := &identityLookupStub{err: status.Error(codes.Unavailable, "private outage")}
	_, _, err := ResolveUserIdentity(t.Context(), hermes.New(stub), TypeStaff, "alice@example.com")
	if !errs.IsKind(err, errs.KindUnavailable) || stub.calls != 1 {
		t.Fatalf("identity outage became not found: %v, calls=%d", err, stub.calls)
	}
}

func TestIdentityLookupMissingUserIsClassifiedNotFound(t *testing.T) {
	t.Parallel()
	stub := &identityLookupStub{}
	_, _, err := ResolveUserIdentity(t.Context(), hermes.New(stub), TypeStaff, "alice@example.com")
	if !errs.IsKind(err, errs.KindNotFound) || stub.calls != 3 {
		t.Fatalf("identity lookup error=%v, calls=%d, want three missing identity lookups", err, stub.calls)
	}
}

func TestNormalizePasswordPrincipal(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ input, want string }{
		{" Alice@Example.COM ", "Alice@Example.COM"},
		{" UserName ", "UserName"},
	} {
		if got := NormalizePasswordPrincipal(tt.input); got != tt.want {
			t.Fatalf("normalized=%q, want %q", got, tt.want)
		}
	}
}

func TestPasswordIdentityLookupPreservesEmailCase(t *testing.T) {
	t.Parallel()
	const email = "Alice@Example.COM"
	stub := &identityLookupStub{}
	_, _, err := ResolveUserIdentity(t.Context(), hermes.New(stub), TypeStaff, NormalizePasswordPrincipal(" "+email+" "))
	if !errs.IsKind(err, errs.KindNotFound) {
		t.Fatalf("lookup error = %v, want NotFound from Hermes stub", err)
	}
	if stub.lookupEmail != email {
		t.Fatalf("Hermes received email %q, want %q", stub.lookupEmail, email)
	}
}
