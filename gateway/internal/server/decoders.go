package server

import (
	"context"
	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *Control) ListDecoders(ctx context.Context, _ *trafficv1.Empty) (*trafficv1.DecoderList, error) {
	if c.decoders == nil {
		return &trafficv1.DecoderList{Status: "decoder host not configured"}, nil
	}
	return c.decoders.List(ctx)
}
func (c *Control) ReloadDecoders(ctx context.Context, req *trafficv1.ReloadDecodersRequest) (*trafficv1.DecoderList, error) {
	if c.decoders == nil {
		return nil, status.Error(codes.FailedPrecondition, "decoder host not configured")
	}
	result, err := c.decoders.Reload(ctx, req)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return result, nil
}
