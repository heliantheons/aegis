package hermes

import (
	"context"
	"errors"

	"github.com/heliantheons/common/errs"
)

// classifyLookupError maps a Hermes resource-lookup gRPC error into a caller-safe
// platform Kind. Upstream rejections other than NotFound (such as service auth
// failures or upstream-side cancellations) are internal system failures.
func classifyLookupError(ctx context.Context, err error, notFoundMessage string) error {
	if err == nil {
		return nil
	}
	rpcErr := errs.FromGRPC(err)
	switch errs.KindOf(rpcErr) {
	case errs.KindNotFound:
		return errs.Wrap(errs.KindNotFound, notFoundMessage, rpcErr)
	case errs.KindUnavailable, errs.KindDeadlineExceeded:
		return rpcErr
	case errs.KindCanceled:
		if errors.Is(ctx.Err(), context.Canceled) {
			return rpcErr
		}
		return errs.Internal(rpcErr)
	default:
		return errs.Internal(rpcErr)
	}
}

// classifyRPCError maps a Hermes non-lookup gRPC error into a caller-safe platform Kind.
func classifyRPCError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	rpcErr := errs.FromGRPC(err)
	switch errs.KindOf(rpcErr) {
	case errs.KindUnavailable, errs.KindDeadlineExceeded:
		return rpcErr
	case errs.KindCanceled:
		if errors.Is(ctx.Err(), context.Canceled) {
			return rpcErr
		}
		return errs.Internal(rpcErr)
	default:
		return errs.Internal(rpcErr)
	}
}

// classifyMutationError maps a Hermes write gRPC error into a caller-safe platform Kind,
// preserving Conflict (AlreadyExists) with a caller-safe message.
func classifyMutationError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	rpcErr := errs.FromGRPC(err)
	if errs.KindOf(rpcErr) == errs.KindConflict {
		return errs.Wrap(errs.KindConflict, "resource already exists", rpcErr)
	}
	return classifyRPCError(ctx, err)
}
