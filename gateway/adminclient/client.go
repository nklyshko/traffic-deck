// Package adminclient connects local management clients (CLI and desktop UI)
// to a running Gateway's private Unix-socket AdminService.
package adminclient

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	trafficv1 "github.com/nklyshko/traffic-deck/gateway/gen/traffic/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// Sentinel error classes returned by Client methods via Error.Unwrap.
var (
	ErrUnavailable     = errors.New("gateway unavailable")
	ErrBusy            = errors.New("decoder manager busy")
	ErrNotFound        = errors.New("decoder distribution not found")
	ErrInvalidArgument = errors.New("invalid decoder request")
	ErrStalePreview    = errors.New("stale update preview")
	ErrConflict        = errors.New("decoder conflict")
	ErrCorruptState    = errors.New("corrupt decoder environment state")
	ErrFailed          = errors.New("decoder operation failed")
)

// Error is a structured error returned from AdminService calls.
type Error struct {
	Kind    error
	Code    codes.Code
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Kind != nil {
		return e.Kind.Error()
	}
	return e.Code.String()
}

func (e *Error) Unwrap() []error {
	out := make([]error, 0, 2)
	if e.Kind != nil {
		out = append(out, e.Kind)
	}
	if e.Cause != nil {
		out = append(out, e.Cause)
	}
	return out
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return &Error{Kind: ErrFailed, Code: codes.Unknown, Message: err.Error(), Cause: err}
	}
	var kind error
	switch st.Code() {
	case codes.Unavailable:
		kind = ErrUnavailable
	case codes.ResourceExhausted:
		kind = ErrBusy
	case codes.NotFound:
		kind = ErrNotFound
	case codes.InvalidArgument:
		kind = ErrInvalidArgument
	case codes.Aborted:
		kind = ErrStalePreview
	case codes.AlreadyExists:
		kind = ErrConflict
	case codes.DataLoss:
		kind = ErrCorruptState
	case codes.FailedPrecondition:
		kind = ErrFailed
	default:
		kind = ErrFailed
	}
	msg := st.Message()
	if kind == ErrUnavailable {
		msg = fmt.Sprintf("Gateway unavailable; start the Gateway for this TRAFFIC_DECK_HOME and check decoders list before retrying: %s", msg)
	}
	return &Error{Kind: kind, Code: st.Code(), Message: msg, Cause: err}
}

// Client dials a Gateway's private AdminService for a specific TRAFFIC_DECK_HOME.
// A disconnected client does not cancel an accepted mutation; inspect committed
// state before retrying.
type Client struct {
	home string
}

func New(home string) *Client { return &Client{home: home} }

func (c *Client) withClient(fn func(trafficv1.AdminServiceClient) error) error {
	path, err := filepath.Abs(filepath.Join(c.home, "run", "admin.sock"))
	if err != nil {
		return err
	}
	target := url.URL{Scheme: "unix", Path: path}
	conn, err := grpc.NewClient(target.String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return classify(err)
	}
	defer conn.Close()
	return classify(fn(trafficv1.NewAdminServiceClient(conn)))
}

func (c *Client) Inspect(ctx context.Context) (*trafficv1.DecoderEnvironmentState, error) {
	var out *trafficv1.DecoderEnvironmentState
	err := c.withClient(func(rpc trafficv1.AdminServiceClient) error {
		var err error
		out, err = rpc.Inspect(ctx, &trafficv1.InspectDecodersRequest{})
		return err
	})
	return out, err
}

func (c *Client) Install(ctx context.Context, req *trafficv1.InstallDecoderRequest) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := c.withClient(func(rpc trafficv1.AdminServiceClient) error {
		var err error
		out, err = rpc.Install(ctx, req)
		return err
	})
	return out, err
}

func (c *Client) Remove(ctx context.Context, name string) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := c.withClient(func(rpc trafficv1.AdminServiceClient) error {
		var err error
		out, err = rpc.Remove(ctx, &trafficv1.RemoveDecoderRequest{Name: name})
		return err
	})
	return out, err
}

func (c *Client) PreviewUpdate(ctx context.Context, req *trafficv1.PreviewUpdateRequest) (*trafficv1.UpdatePreview, error) {
	var out *trafficv1.UpdatePreview
	err := c.withClient(func(rpc trafficv1.AdminServiceClient) error {
		var err error
		out, err = rpc.PreviewUpdate(ctx, req)
		return err
	})
	return out, err
}

func (c *Client) ApplyUpdate(ctx context.Context, previewID string) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := c.withClient(func(rpc trafficv1.AdminServiceClient) error {
		var err error
		out, err = rpc.ApplyUpdate(ctx, &trafficv1.ApplyUpdateRequest{PreviewId: previewID})
		return err
	})
	return out, err
}

func (c *Client) Prepare(ctx context.Context) (*trafficv1.DecoderMutationResult, error) {
	var out *trafficv1.DecoderMutationResult
	err := c.withClient(func(rpc trafficv1.AdminServiceClient) error {
		var err error
		out, err = rpc.Prepare(ctx, &trafficv1.PrepareDecodersRequest{})
		return err
	})
	return out, err
}
