package outbound

import (
	"context"
	"errors"

	"github.com/kenzietann/omamori/internal/outbound/internal/wire"
)

// TokenUsage is measured only when the provider explicitly reported both
// nonnegative counters. Missing usage is distinguishable from reported zero.
type TokenUsage = wire.TokenUsage

type RequestCost struct {
	WireBytes     int
	InputReserve  int
	OutputReserve int
}

// NativeRequestMeter measures its actual serialized dispatch body without
// contacting the provider (or loading model weights).
type NativeRequestMeter interface {
	NativeRequestCost(SafeRequest) (RequestCost, error)
}

var ErrUnmetered = errors.New("the provider cannot measure its native review request")

func MeasureNativeRequest(provider Provider, request Request, workspace string) (RequestCost, error) {
	m, ok := provider.(NativeRequestMeter)
	if !ok {
		return RequestCost{}, ErrUnmetered
	}
	guard, err := New(provider, workspace)
	if err != nil {
		return RequestCost{}, err
	}
	safe, err := guard.prepare(request)
	if err != nil {
		return RequestCost{}, err
	}
	safe.singleAttempt = true
	return measuredCost(m, safe)
}

func measuredCost(m NativeRequestMeter, safe SafeRequest) (RequestCost, error) {
	c, err := m.NativeRequestCost(safe)
	if err != nil {
		return RequestCost{}, err
	}
	if c.WireBytes < 1 || c.WireBytes > 1<<20 || c.InputReserve < 1 || c.InputReserve > 2<<20 || c.OutputReserve != safe.request.MaxOutputTokens || c.OutputReserve < 1 {
		return RequestCost{}, ErrInvalidSetup
	}
	return c, nil
}

// Reserve the whole encoded body at one token per byte plus chat/template
// overhead. This is conservative admission accounting, not a tokenizer count.
// Services with a hard input context cap may replace InputReserve with that cap.
func WireCost(bytes, messages, outputLimit int) (RequestCost, error) {
	if bytes <= 0 || bytes > 1<<20 || messages < 1 || messages > 1024 || outputLimit < 1 || outputLimit > 4096 {
		return RequestCost{}, ErrInvalidSetup
	}
	return RequestCost{WireBytes: bytes, InputReserve: bytes + 256 + 16*(messages+1), OutputReserve: outputLimit}, nil
}

type reservationKey struct{}

// WithNativeReservation pins the admission allowance for the final guarded send,
// even if a replay of packet construction changes its byte length.
func WithNativeReservation(ctx context.Context, cost RequestCost) context.Context {
	return context.WithValue(ctx, reservationKey{}, cost)
}
func verifyReservation(ctx context.Context, p Provider, safe SafeRequest) error {
	limit, ok := ctx.Value(reservationKey{}).(RequestCost)
	if !ok {
		return nil
	}
	m, ok := p.(NativeRequestMeter)
	if !ok {
		return ErrUnmetered
	}
	actual, err := measuredCost(m, safe)
	if err != nil {
		return err
	}
	if actual.InputReserve > limit.InputReserve || actual.OutputReserve > limit.OutputReserve {
		return errors.New("the final guarded request exceeds its token reservation")
	}
	return nil
}

// MeasuredTokens records presence of the two native Ollama counters.
func MeasuredTokens(input, output *int64) TokenUsage { return wire.Measured(input, output) }
