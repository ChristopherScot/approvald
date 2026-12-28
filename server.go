package main

// Everything in this file knows the API exists. main.go does not: it
// calls handler() and starts whatever comes back.
//
// The service implements the generated api.Handler, so adding a path to
// openapi.yml and running `homelabctl regen` makes this fail to compile
// until a method exists for it. That is the point of generating from the
// spec: the contract is checked, not remembered.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ogen-go/ogen/middleware"
	"github.com/ogen-go/ogen/ogenerrors"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/ChristopherScot/approvald/api"
)

// Request metrics, labelled by the spec's operation ID.
//
// That is load-bearing here beyond the usual cardinality argument: the
// path of a tap contains a live capability token. Labelling by path
// would write every token anyone ever used into the monitoring stack,
// where it outlives the request it authorised. An operation ID comes
// from the spec, so a caller cannot put anything into a label.
var (
	requests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "http_requests_total",
		Help: "Requests by operation, method and status.",
	}, []string{"operation", "method", "status"})

	latency = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "http_request_duration_seconds",
		Help:    "Request latency by operation and method.",
		Buckets: prometheus.DefBuckets,
	}, []string{"operation", "method"})
)

// observe logs and measures every request that reaches a known
// operation. A request to an unrouted path is rejected by the generated
// router before this runs, so a URL - and the token in it - can never
// become a label or a log field.
//
// This is what replaced chi's middleware.Logger, which writes
// r.RequestURI verbatim and would have logged a live capability token on
// every tap, before the handler even ran.
func observe(req middleware.Request, next middleware.Next) (middleware.Response, error) {
	if req.OperationID == "getHealthz" {
		return next(req)
	}

	start := time.Now()
	resp, err := next(req)

	status := strconv.Itoa(http.StatusOK)
	if err != nil {
		status = strconv.Itoa(http.StatusInternalServerError)
	}
	elapsed := time.Since(start)

	requests.WithLabelValues(req.OperationID, req.Raw.Method, status).Inc()
	latency.WithLabelValues(req.OperationID, req.Raw.Method).Observe(elapsed.Seconds())

	slog.Info("request",
		"method", req.Raw.Method,
		"operation", req.OperationID,
		"status", status,
		"duration_ms", elapsed.Milliseconds())
	return resp, err
}

// service adapts this service's logic to the generated api.Handler.
// The logic itself lives in approval.go and knows nothing about ogen.
type service struct{ s *server }

func (svc service) GetHealthz(context.Context) (*api.Health, error) {
	return &api.Health{Status: api.HealthStatusOk}, nil
}

// Register mints the tap URLs for a nonce. The bearer token was already
// checked by the generated security handler, so by here the caller is
// authorised.
func (svc service) Register(_ context.Context, req *api.RegisterReq) (api.RegisterRes, error) {
	reg, err := svc.s.register(req.Nonce, req.Detail.Or(""))
	switch {
	case errors.Is(err, errBadNonce):
		return &api.RegisterBadRequest{Message: "invalid nonce"}, nil
	case errors.Is(err, errDuplicate):
		return &api.RegisterConflict{Message: "nonce already registered"}, nil
	case err != nil:
		return nil, err
	}
	return reg, nil
}

// CreateVaultRequest registers a Vault read or mint. The bearer token
// was checked by the generated security handler.
func (svc service) CreateVaultRequest(_ context.Context, req *api.CreateVaultRequestReq) (api.CreateVaultRequestRes, error) {
	reg, err := svc.s.createVaultRequest(vaultKind(req.Kind), req.Path,
		req.Field.Or(""), valueFormat(req.Format.Or("")))
	var bad *badRequestError
	if errors.As(err, &bad) {
		return &api.CreateVaultRequestBadRequest{Message: bad.msg}, nil
	}
	if err != nil {
		return nil, err
	}
	return reg, nil
}

// GetVaultResult answers the requester. The collect token arrives in the
// context from HandleCollectToken, because only the handler knows which
// request it has to match.
func (svc service) GetVaultResult(ctx context.Context, p api.GetVaultResultParams) (api.GetVaultResultRes, error) {
	tok, _ := ctx.Value(collectTokenKey{}).(string)
	res, err := svc.s.vaultStore.collect(p.ID, tok)
	if err != nil {
		return &api.GetVaultResultNotFound{Message: "no such request"}, nil
	}
	return res, nil
}

func (svc service) VaultConfirm(_ context.Context, p api.VaultConfirmParams) (api.VaultConfirmRes, error) {
	pg := svc.s.vaultConfirmPage(p.ID, p.Token)
	body := strings.NewReader(pg.render())
	switch pg.code {
	case http.StatusOK:
		return &api.VaultConfirmOK{Data: body}, nil
	case http.StatusNotFound:
		return &api.VaultConfirmNotFound{Data: body}, nil
	case http.StatusGone:
		return &api.VaultConfirmGone{Data: body}, nil
	}
	return nil, unmappedStatus("vaultConfirm", pg.code)
}

func (svc service) VaultDecide(ctx context.Context, p api.VaultDecideParams) (api.VaultDecideRes, error) {
	login, pg := svc.s.vaultDecide(ctx, p.ID, p.Token, string(p.Verb))
	if login != nil {
		return &api.VaultDecideSeeOther{Location: login.redirect, SetCookie: login.cookie}, nil
	}
	body := strings.NewReader(pg.render())
	switch pg.code {
	case http.StatusNotFound:
		return &api.VaultDecideNotFound{Data: body}, nil
	case http.StatusGone:
		return &api.VaultDecideGone{Data: body}, nil
	case http.StatusInternalServerError:
		return &api.VaultDecideInternalServerError{Data: body}, nil
	case http.StatusBadGateway:
		return &api.VaultDecideBadGateway{Data: body}, nil
	case http.StatusOK:
		return &api.VaultDecideOK{Data: body}, nil
	}
	return nil, unmappedStatus("vaultDecide", pg.code)
}

func (svc service) VaultCallback(ctx context.Context, p api.VaultCallbackParams) (api.VaultCallbackRes, error) {
	pg := svc.s.vaultCallback(ctx, p.State.Or(""), p.Code.Or(""), p.Error.Or(""), p.ApprovaldLogin.Or(""))
	body := strings.NewReader(pg.render())
	switch pg.code {
	case http.StatusForbidden:
		return &api.VaultCallbackForbidden{Data: body}, nil
	case http.StatusNotFound:
		return &api.VaultCallbackNotFound{Data: body}, nil
	case http.StatusGone:
		return &api.VaultCallbackGone{Data: body}, nil
	case http.StatusInternalServerError:
		return &api.VaultCallbackInternalServerError{Data: body}, nil
	case http.StatusBadGateway:
		return &api.VaultCallbackBadGateway{Data: body}, nil
	case http.StatusOK:
		return &api.VaultCallbackOK{Data: body}, nil
	}
	return nil, unmappedStatus("vaultCallback", pg.code)
}

func (svc service) TapConfirm(_ context.Context, p api.TapConfirmParams) (api.TapConfirmRes, error) {
	pg := svc.s.confirmPage(p.Nonce, p.Token, string(p.Verb))
	body := strings.NewReader(pg.render())
	switch pg.code {
	case http.StatusOK:
		return &api.TapConfirmOK{Data: body}, nil
	case http.StatusNotFound:
		return &api.TapConfirmNotFound{Data: body}, nil
	case http.StatusGone:
		return &api.TapConfirmGone{Data: body}, nil
	}
	return nil, unmappedStatus("tapConfirm", pg.code)
}

func (svc service) Tap(_ context.Context, p api.TapParams) (api.TapRes, error) {
	pg := svc.s.decide(p.Nonce, p.Token, string(p.Verb))
	body := strings.NewReader(pg.render())
	switch pg.code {
	case http.StatusOK:
		return &api.TapOK{Data: body}, nil
	case http.StatusNotFound:
		return &api.TapNotFound{Data: body}, nil
	case http.StatusGone:
		return &api.TapGone{Data: body}, nil
	case http.StatusBadGateway:
		return &api.TapBadGateway{Data: body}, nil
	}
	return nil, unmappedStatus("tap", pg.code)
}

// NewError renders an error as the spec's Error schema, and logs it -
// ogen returns the error to the caller but does not log it, so without
// this a failure leaves nothing on the server saying what happened.
//
// The status comes from ogen for a request that ogen refuses. These are
// not handler errors: a rejected bearer token, an undecodable body and a
// bad path parameter all arrive here as typed errors carrying their own
// status. Answering 500 to all of them told an unauthorized caller that
// the service was broken, when it had correctly refused them.
//
// Anything else is ours and unexpected, so it is a 500 - and the message
// is fixed, because an internal error string is not something a caller
// should be told.
func (svc service) NewError(_ context.Context, err error) *api.ErrorStatusCode {
	code := http.StatusInternalServerError
	// ErrorCode alone also gives 415 when a generated client that a handler
	// calls gets an unexpected Content-Type.
	var rejected ogenerrors.Error
	if errors.As(err, &rejected) {
		code = ogenerrors.ErrorCode(err)
	}

	msg := http.StatusText(code)
	if code == http.StatusInternalServerError {
		slog.Error("handler failed", "err", err)
		msg = "internal error"
	} else {
		slog.Info("request refused", "status", code, "reason", refusalReason(err))
	}

	return &api.ErrorStatusCode{
		StatusCode: code,
		Response:   api.Error{Message: msg},
	}
}

// refusalReason describes a refused request for the log. ogen's parameter
// errors quote the rejected value, and in a mangled approval link that can
// be the token, so only the parameter's name is logged.
func refusalReason(err error) string {
	var params *ogenerrors.DecodeParamsError
	if !errors.As(err, &params) {
		return err.Error()
	}
	reason := "bad parameter in " + params.OperationID()
	var param *ogenerrors.DecodeParamError
	if errors.As(err, &param) {
		reason += ": " + param.Name
	}
	return reason
}

// HandleRegisterToken checks the bearer token on POST /register.
//
// Generated from the spec's securitySchemes, so the check cannot be
// forgotten on an operation that declares it - which a hand-written
// `if !authorized` at the top of a handler can be.
func (svc service) HandleRegisterToken(ctx context.Context, _ api.OperationName, t api.RegisterToken) (context.Context, error) {
	if !svc.s.registerAuthorized(t.Token) {
		return ctx, errors.New("unauthorized")
	}
	return ctx, nil
}

// unmappedStatus is the error for a page whose status the operation's
// responses do not list. NewError logs it and answers 500, so an
// unlisted status cannot go out as a 200 reporting success.
func unmappedStatus(op string, code int) error {
	return fmt.Errorf("%s: page status %d is not in the spec's responses", op, code)
}

type collectTokenKey struct{}

// HandleCollectToken passes the presented token on to GetVaultResult.
// It cannot check it here: the token belongs to one request, and which
// one is a path parameter this handler does not see.
func (svc service) HandleCollectToken(ctx context.Context, _ api.OperationName, t api.CollectToken) (context.Context, error) {
	if t.Token == "" {
		return ctx, errors.New("unauthorized")
	}
	return context.WithValue(ctx, collectTokenKey{}, t.Token), nil
}

func handler() (http.Handler, error) {
	s, err := newServer()
	if err != nil {
		return nil, err
	}
	svc := service{s: s}

	// Runs for the life of the process; expired requests are swept so a
	// nonce cannot be tapped long after the command that asked for it.
	go s.store.reapLoop(context.Background(), time.Minute)
	go s.vaultStore.reapLoop(context.Background(), time.Minute)

	return handlerWith(svc)
}

// handlerWith builds the routes around an already-constructed service,
// so a test can supply one without the environment this reads from.
func handlerWith(svc service) (http.Handler, error) {
	srv, err := api.NewServer(svc, svc, api.WithMiddleware(observe))
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	// Not in the spec, because it is the platform's endpoint rather than
	// this service's API. The deployment annotates this pod to be scraped
	// here; without it the annotation points at a 404.
	mux.Handle("/metrics", promhttp.Handler())
	mux.Handle("/", srv)
	return mux, nil
}

// newServer reads the configuration this service needs. Anything missing
// is fatal rather than defaulted: a blank REGISTER_TOKEN would leave the
// register endpoint open, and a blank NTFY_URL would make every decision
// silently un-notified.
func newServer() (*server, error) {
	var missing []string
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			missing = append(missing, k)
		}
		return v
	}
	s := &server{
		store:         newStore(),
		baseURL:       env("BASE_URL"),
		ntfyURL:       env("NTFY_URL"),
		ntfyToken:     env("NTFY_TOKEN"),
		respTopic:     env("RESPONSE_TOPIC"),
		registerToken: env("REGISTER_TOKEN"),
		client:        &http.Client{Timeout: 10 * time.Second},
		vaultStore:    newVaultStore(),
		vault:         &vaultClient{addr: env("VAULT_ADDR"), client: &http.Client{Timeout: 10 * time.Second}},
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required environment: %s", strings.Join(missing, ", "))
	}
	return s, nil
}
