package hermes

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/heliantheons/common/errs"
)

func TestClassifyLookupError(t *testing.T) {
	t.Parallel()

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		err      error
		wantKind errs.Kind
		wantMsg  string
	}{
		{
			name:     "not found uses safe resource message",
			ctx:      t.Context(),
			err:      status.Error(codes.NotFound, "raw db detail"),
			wantKind: errs.KindNotFound,
			wantMsg:  "application not found",
		},
		{
			name:     "unavailable stays 503",
			ctx:      t.Context(),
			err:      status.Error(codes.Unavailable, "dial refused"),
			wantKind: errs.KindUnavailable,
			wantMsg:  errs.KindUnavailable.DefaultMessage(),
		},
		{
			name:     "deadline exceeded stays 504",
			ctx:      t.Context(),
			err:      status.Error(codes.DeadlineExceeded, "rpc timeout"),
			wantKind: errs.KindDeadlineExceeded,
			wantMsg:  errs.KindDeadlineExceeded.DefaultMessage(),
		},
		{
			name:     "caller canceled preserves KindCanceled",
			ctx:      canceledCtx,
			err:      status.Error(codes.Canceled, "client closed"),
			wantKind: errs.KindCanceled,
			wantMsg:  errs.KindCanceled.DefaultMessage(),
		},
		{
			name:     "upstream canceled becomes internal",
			ctx:      t.Context(),
			err:      status.Error(codes.Canceled, "upstream restarted"),
			wantKind: errs.KindInternal,
			wantMsg:  errs.KindInternal.DefaultMessage(),
		},
		{
			name:     "unauthenticated service rpc becomes internal",
			ctx:      t.Context(),
			err:      status.Error(codes.Unauthenticated, "bad service token"),
			wantKind: errs.KindInternal,
			wantMsg:  errs.KindInternal.DefaultMessage(),
		},
		{
			name:     "non-grpc error becomes internal",
			ctx:      t.Context(),
			err:      errors.New("unexpected decode failure"),
			wantKind: errs.KindInternal,
			wantMsg:  errs.KindInternal.DefaultMessage(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := classifyLookupError(tc.ctx, tc.err, "application not found")
			e := errs.From(got)
			if e.Kind != tc.wantKind || e.PublicMessage() != tc.wantMsg {
				t.Fatalf("classifyLookupError() = (%v, %q), want (%v, %q)", e.Kind, e.PublicMessage(), tc.wantKind, tc.wantMsg)
			}
		})
	}
}

func TestClassifyRPCErrorDoesNotLeakNotFoundAsClientError(t *testing.T) {
	t.Parallel()

	got := classifyRPCError(t.Context(), status.Error(codes.NotFound, "internal missing record"))
	if errs.KindOf(got) != errs.KindInternal {
		t.Fatalf("classifyRPCError(NotFound) kind = %v, want %v", errs.KindOf(got), errs.KindInternal)
	}
}

func TestClassifyMutationErrorPreservesConflictWithSafeMessage(t *testing.T) {
	t.Parallel()

	got := classifyMutationError(t.Context(), status.Error(codes.AlreadyExists, "duplicate key uk_phone"))
	e := errs.From(got)
	if e.Kind != errs.KindConflict || e.PublicMessage() != "resource already exists" {
		t.Fatalf("classifyMutationError(AlreadyExists) = (%v, %q), want (%v, %q)", e.Kind, e.PublicMessage(), errs.KindConflict, "resource already exists")
	}

	notFound := classifyMutationError(t.Context(), status.Error(codes.NotFound, "raw detail"))
	if errs.KindOf(notFound) != errs.KindInternal {
		t.Fatalf("classifyMutationError(NotFound) kind = %v, want %v", errs.KindOf(notFound), errs.KindInternal)
	}
}
