package main

// Vault requests: one read or one mint, approved by a person logging in
// to Vault.
//
// The flow, and who holds what at each step:
//
//  1. The requester registers kind + path and gets an approve URL and a
//     collect token. Nothing has touched Vault.
//  2. The person opens the approve URL and sees the request as it was
//     registered. Deny ends it. Approve starts an OIDC login against
//     Vault's `approvald` role, sets a cookie binding that login to this
//     browser, and redirects there.
//  3. The login returns to /vault/callback, which acts only if the
//     browser presents that cookie - so a login started by someone else
//     holding the link, and handed to the person as a bare Authelia URL,
//     approves nothing. Only now does a Vault token
//     exist - the person's, from that login - and it is used for the one
//     registered operation and then revoked. It is never stored.
//  4. The requester polls the result with its collect token. A read's
//     wrapping token is in exactly one response.
//
// Like approval.go, this knows nothing about ogen; server.go adapts it.

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ChristopherScot/approvald/api"
)

const (
	// The budget for the callback's own Vault calls: redeeming the login
	// and doing the operation. The person's time at the login page is not
	// in it - that is bounded by requestTTL.
	vaultCallbackTimeout = 15 * time.Second

	// The cookie that binds a login to the browser that pressed approve.
	loginCookie = "approvald_login"
)

// secretPath is a secret's path inside the kv mount, validated: the
// segments are plain names, so nothing can climb out of the mount or
// reach another endpoint.
type secretPath string

func parseSecretPath(s string) (secretPath, error) {
	if s == "" || len(s) > 256 {
		return "", errors.New("path must be 1-256 characters")
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("path segments must be non-empty names")
		}
		if !isPlainName(seg) {
			return "", errors.New("path segments may contain only letters, digits, '.', '-' and '_'")
		}
	}
	return secretPath(s), nil
}

// dataPath is the KV v2 API path for the secret.
func (p secretPath) dataPath() string { return kvMount + "/data/" + string(p) }

// String is the path as `vault kv` and a person write it.
func (p secretPath) String() string { return kvMount + "/" + string(p) }

func isPlainName(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

type vaultKind string

const (
	kindRead vaultKind = "read"
	kindMint vaultKind = "mint"
)

// valueFormat is how a mint generates its value.
type valueFormat string

const (
	formatHex32       valueFormat = "hex32"
	formatBase64url32 valueFormat = "base64url32"
)

// generate returns a new value: 32 random bytes in the format's encoding.
func (f valueFormat) generate() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	switch f {
	case formatHex32:
		return hex.EncodeToString(b), nil
	case formatBase64url32:
		return base64.RawURLEncoding.EncodeToString(b), nil
	}
	return "", fmt.Errorf("unknown format %q", f)
}

func (f valueFormat) describe() string {
	switch f {
	case formatBase64url32:
		return "32-byte random value (base64url)"
	}
	return "32-byte random value (hex)"
}

// vaultStatus is where a request is. The requester sees awaiting,
// loggingIn and working all as "pending".
type vaultStatus string

const (
	statusAwaiting  vaultStatus = "awaiting"   // registered, nobody has acted
	statusLoggingIn vaultStatus = "logging-in" // approve pressed, login under way
	statusWorking   vaultStatus = "working"    // login returned, Vault call in flight
	statusDone      vaultStatus = "done"
	statusCollected vaultStatus = "collected"
	statusDenied    vaultStatus = "denied"
	statusFailed    vaultStatus = "failed"
)

// open reports whether the person can still approve or deny.
func (s vaultStatus) open() bool { return s == statusAwaiting || s == statusLoggingIn }

// decided reports whether the request has its final outcome.
func (s vaultStatus) decided() bool {
	switch s {
	case statusDone, statusCollected, statusDenied, statusFailed:
		return true
	}
	return false
}

type vaultRequest struct {
	id           string
	token        string // the approve URL's capability
	collectToken string // the requester's, for the result
	kind         vaultKind
	path         secretPath
	field        string
	format       valueFormat

	status    vaultStatus
	decidedAt time.Time
	// approveBy ends the time to approve or deny. It matters only while
	// the request is open.
	approveBy time.Time
	// wrapExpires is when Vault expires a successful read's wrapping
	// token, after which it is not handed over.
	wrapExpires time.Time
	// Set when approve starts a login. Vault checks the nonce; the
	// callback checks the browser presents loginSecret in its cookie.
	state       string
	clientNonce string
	loginSecret string
	// A read's wrapping token, until it is collected.
	wrapToken string
	// Why it failed, for the person and the requester. Never contains a
	// secret or a token.
	message string
}

// describe says what approving will do, in the words the person reads.
// Built only from the registered request, never from the URL.
func (r *vaultRequest) describe() string {
	if r.kind == kindMint {
		return fmt.Sprintf("Create a new secret at %s, with %q set to a generated %s. It will not overwrite an existing secret.",
			r.path, r.field, r.format.describe())
	}
	return fmt.Sprintf("Read the secret at %s, all fields. It is handed over once, response-wrapped, to whoever registered this request.",
		r.path)
}

// expired reports whether an open request's time to approve has passed.
func (r *vaultRequest) expired(now time.Time) bool {
	return r.status.open() && now.After(r.approveBy)
}

// wrapLapsed reports whether a successful read's wrapping token has
// expired in Vault.
func (r *vaultRequest) wrapLapsed(now time.Time) bool {
	return r.status == statusDone && r.kind == kindRead && now.After(r.wrapExpires)
}

func (r *vaultRequest) collectable(now time.Time) bool {
	if r.status.decided() {
		return now.Sub(r.decidedAt) > retainAfterDecision
	}
	return now.Sub(r.approveBy) > retainAfterDecision
}

type vaultStore struct {
	mu      sync.Mutex
	m       map[string]*vaultRequest
	byState map[string]string // OIDC state -> request id
	now     func() time.Time
}

func newVaultStore() *vaultStore {
	return &vaultStore{m: map[string]*vaultRequest{}, byState: map[string]string{}, now: time.Now}
}

func (s *vaultStore) add(r *vaultRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[r.id] = r
}

// openRequest finds the request an approve URL names, if it is still
// open: errUnknown for an unknown id or the wrong token - the same
// answer, so a caller cannot probe for ids; errExpired for one still
// open past its time to approve; errAlreadyDecided for one decided,
// however long ago. The caller holds s.mu.
func (s *vaultStore) openRequest(id, token string) (*vaultRequest, error) {
	r, ok := s.m[id]
	if !ok || subtle.ConstantTimeCompare([]byte(r.token), []byte(token)) != 1 {
		return nil, errUnknown
	}
	if r.expired(s.now()) {
		return nil, errExpired
	}
	if !r.status.open() {
		return nil, errAlreadyDecided
	}
	return r, nil
}

// peekOpen returns a copy of an open request, for rendering or for a
// check before calling Vault.
func (s *vaultStore) peekOpen(id, token string) (vaultRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.openRequest(id, token)
	if err != nil {
		return vaultRequest{}, err
	}
	return *r, nil
}

// startLogin records the OIDC state an approve began. Pressing approve
// again - an abandoned login, say - replaces it, and the old state stops
// working.
func (s *vaultStore) startLogin(id, token, state, clientNonce, loginSecret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.openRequest(id, token)
	if err != nil {
		return err
	}
	delete(s.byState, r.state)
	r.status, r.state, r.clientNonce, r.loginSecret = statusLoggingIn, state, clientNonce, loginSecret
	s.byState[state] = id
	return nil
}

func (s *vaultStore) deny(id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.openRequest(id, token)
	if err != nil {
		return err
	}
	delete(s.byState, r.state)
	r.state = ""
	s.decide(r, statusDenied)
	return nil
}

// claim takes the request a login returned for, once, if the login came
// back to the browser that started it. The state is consumed here, so a
// replayed callback finds nothing.
//
// A login arriving in another browser fails the request rather than
// waiting: it means someone pressed approve with the link and handed the
// person the login URL, and the requester should hear about it.
func (s *vaultStore) claim(state, loginSecret string) (vaultRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byState[state]
	if !ok {
		return vaultRequest{}, errUnknownLogin
	}
	delete(s.byState, state)
	r := s.m[id]
	if r == nil || r.status != statusLoggingIn {
		return vaultRequest{}, errUnknownLogin
	}
	if r.expired(s.now()) {
		return vaultRequest{}, errExpired
	}
	if subtle.ConstantTimeCompare([]byte(r.loginSecret), []byte(loginSecret)) != 1 {
		slog.Warn("vault login returned to a browser that did not start it", "id", r.id)
		r.message = "The login came back in a different browser from the one that pressed approve, so nothing was done. Someone may have tried to get an approval without the request being seen."
		s.decide(r, statusFailed)
		return vaultRequest{}, errWrongBrowser
	}
	r.status = statusWorking
	return *r, nil
}

// succeedRead records a read's success. Its wrapping token is held
// until collected, or until Vault expires it: readWrapTTL from wrappedAt,
// taken before the read, since Vault starts the clock when it answers
// rather than when this records it.
func (s *vaultStore) succeedRead(id, wrapToken string, wrappedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.m[id]; r != nil {
		s.decide(r, statusDone)
		r.wrapToken, r.wrapExpires = wrapToken, wrappedAt.Add(readWrapTTL)
	}
}

// succeedMint records a mint's success. It hands nothing over.
func (s *vaultStore) succeedMint(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.m[id]; r != nil {
		s.decide(r, statusDone)
	}
}

// fail records why a claimed request did not happen.
func (s *vaultStore) fail(id, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.m[id]; r != nil {
		r.message = message
		s.decide(r, statusFailed)
	}
}

// decide moves a request to an outcome. The caller holds s.mu.
func (s *vaultStore) decide(r *vaultRequest, status vaultStatus) {
	r.status, r.decidedAt = status, s.now()
}

// collect reports a request's state to its requester. A read's wrapping
// token is handed over exactly once; that handover is the only change
// collecting makes.
func (s *vaultStore) collect(id, collectToken string) (*api.VaultResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[id]
	if !ok || subtle.ConstantTimeCompare([]byte(r.collectToken), []byte(collectToken)) != 1 {
		return nil, errUnknown
	}
	now := s.now()
	res := &api.VaultResult{}
	switch {
	case r.expired(now):
		res.Status = api.VaultResultStatusExpired
	case r.wrapLapsed(now):
		// Vault has expired the wrapping token; handing it over would only
		// make the requester's unwrap fail in a way that looks like theft.
		res.Status = api.VaultResultStatusFailed
		res.Message = api.NewOptString("Approved, but not collected within " + readWrapTTL.String() + ", so the wrapped secret expired. Ask again.")
	case r.status == statusDone && r.kind == kindRead:
		res.Status = api.VaultResultStatusDone
		res.WrapToken = api.NewOptString(r.wrapToken)
		r.wrapToken, r.status = "", statusCollected
	case r.status == statusDone:
		res.Status = api.VaultResultStatusDone
	case r.status == statusCollected:
		res.Status = api.VaultResultStatusCollected
	case r.status == statusDenied:
		res.Status = api.VaultResultStatusDenied
	case r.status == statusFailed:
		res.Status = api.VaultResultStatusFailed
		res.Message = api.NewOptString(r.message)
	default:
		res.Status = api.VaultResultStatusPending
	}
	return res, nil
}

func (s *vaultStore) reapLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reap()
		}
	}
}

func (s *vaultStore) reap() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, r := range s.m {
		if r.collectable(now) {
			delete(s.byState, r.state)
			delete(s.m, id)
		}
	}
}

var (
	errAlreadyDecided = &userError{http.StatusGone, "Already decided", "This request was already decided."}
	errUnknownLogin   = &userError{http.StatusNotFound, "Not found", "This login does not belong to a pending request. Open the approval link again."}
	// Forbidden rather than not found: the login is real, and the page
	// says why it was refused.
	errWrongBrowser = &userError{http.StatusForbidden, "Not approved",
		"This login did not start from the approval page in this browser, so nothing was done. If you did not open an approval link just now, someone may have sent you this login."}
)

// badRequestError is a registration the service refuses, with a message
// safe to return to the requester.
type badRequestError struct{ msg string }

func (e *badRequestError) Error() string { return e.msg }

// createVaultRequest registers a request and returns where to approve it.
func (s *server) createVaultRequest(kind vaultKind, rawPath, field string, format valueFormat) (*api.VaultRequest, error) {
	path, err := parseSecretPath(rawPath)
	if err != nil {
		return nil, &badRequestError{err.Error()}
	}
	switch kind {
	case kindMint:
		if field == "" || len(field) > 64 || !isPlainName(field) {
			return nil, &badRequestError{"a mint needs a field: letters, digits, '.', '-' and '_'"}
		}
		if format == "" {
			format = formatHex32
		}
	case kindRead:
		if field != "" || format != "" {
			return nil, &badRequestError{"field and format apply to a mint only; a read returns every field"}
		}
	default:
		// The spec's enum admits only these two. Reaching here means that
		// check is gone, and an unknown kind would be shown as a read.
		return nil, fmt.Errorf("unknown request kind %q", kind)
	}

	r := &vaultRequest{kind: kind, path: path, field: field, format: format, status: statusAwaiting}
	for _, v := range []*string{&r.id, &r.token, &r.collectToken} {
		if *v, err = randHex(32); err != nil {
			return nil, fmt.Errorf("minting token: %w", err)
		}
	}
	r.approveBy = s.vaultStore.now().Add(requestTTL)
	s.vaultStore.add(r)
	slog.Info("vault request registered", "id", r.id, "kind", kind, "path", path.String())

	return &api.VaultRequest{
		ID:               r.id,
		ApproveURL:       fmt.Sprintf("%s/v/%s/%s", s.baseURL, r.id, r.token),
		CollectToken:     r.collectToken,
		ExpiresInSeconds: int(requestTTL.Seconds()),
	}, nil
}

// vaultConfirmPage shows the request and the two buttons.
func (s *server) vaultConfirmPage(id, token string) page {
	r, err := s.vaultStore.peekOpen(id, token)
	if err != nil {
		return errorPage(err)
	}
	base := fmt.Sprintf("/v/%s/%s/", url.PathEscape(id), url.PathEscape(token))
	return page{
		code:  http.StatusOK,
		title: "Vault request",
		msg:   r.describe(),
		form: fmt.Sprintf(`<form method="POST" action="%s"><button type="submit">Log in to Vault and approve</button></form>
<form method="POST" action="%s"><button type="submit" style="background:#444;margin-top:1rem">Deny</button></form>`,
			html.EscapeString(base+"approve"), html.EscapeString(base+"deny")),
	}
}

// loginRedirect is what pressing approve produces: where to send the
// browser, and the cookie that binds the login to it.
type loginRedirect struct {
	redirect string
	cookie   string
}

// vaultDecide denies, or starts the login that approves.
//
// It returns a redirect, or - when there is none to make - the page to
// show instead.
func (s *server) vaultDecide(ctx context.Context, id, token, verb string) (*loginRedirect, page) {
	if verb == "deny" {
		if err := s.vaultStore.deny(id, token); err != nil {
			return nil, errorPage(err)
		}
		slog.Info("vault request denied", "id", id)
		return nil, page{http.StatusOK, "Denied", "Nothing was read or written. You can close this page.", ""}
	}

	// Check before calling Vault, so a dead or decided link says so
	// without a round trip.
	if _, err := s.vaultStore.peekOpen(id, token); err != nil {
		return nil, errorPage(err)
	}
	clientNonce, err := randHex(16)
	if err != nil {
		return nil, errorPage(err)
	}
	loginSecret, err := randHex(32)
	if err != nil {
		return nil, errorPage(err)
	}
	authURL, state, err := s.vault.authURL(ctx, s.baseURL+"/vault/callback", clientNonce)
	if err != nil {
		slog.Error("starting vault login", "id", id, "err", err)
		return nil, page{http.StatusBadGateway, "Could not reach Vault", "Could not start the Vault login. Try again.", ""}
	}
	if err := s.vaultStore.startLogin(id, token, state, clientNonce, loginSecret); err != nil {
		return nil, errorPage(err)
	}
	// Lax, not Strict: the callback is reached by a cross-site redirect
	// from the login, a top-level GET, which Lax sends and Strict does not.
	cookie := (&http.Cookie{
		Name: loginCookie, Value: loginSecret, Path: "/vault/callback",
		MaxAge: int(requestTTL.Seconds()), HttpOnly: true,
		Secure: strings.HasPrefix(s.baseURL, "https://"), SameSite: http.SameSiteLaxMode,
	}).String()
	return &loginRedirect{redirect: authURL, cookie: cookie}, page{}
}

// vaultCallback finishes the login and performs the registered operation
// with the resulting token, then revokes it.
func (s *server) vaultCallback(ctx context.Context, state, code, loginError, loginSecret string) page {
	if state == "" {
		return errorPage(errUnknownLogin)
	}
	r, err := s.vaultStore.claim(state, loginSecret)
	if err != nil {
		return errorPage(err)
	}
	fail := func(status int, msg string) page {
		s.vaultStore.fail(r.id, msg)
		slog.Info("vault request failed", "id", r.id, "reason", msg)
		return page{status, "Not done", msg, ""}
	}
	if loginError != "" || code == "" {
		return fail(http.StatusOK, "The Vault login did not complete, so nothing was read or written.")
	}

	// Detached from the request: once the login code is spent, giving up
	// because the browser went away would strand a live token.
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vaultCallbackTimeout)
	defer cancel()

	token, err := s.vault.login(opCtx, state, code, r.clientNonce)
	if errors.Is(err, errUnexpectedPolicies) {
		// err also says whether revoking the refused token failed.
		slog.Error("vault login carried unexpected policies; refused", "id", r.id, "err", err)
		return fail(http.StatusOK, "The Vault login did not carry the expected "+oidcPolicy+" policy alone. The request was refused before any secret was read or written. Check the OIDC role and any policies on your Vault entity or its groups.")
	}
	if errors.Is(err, errRoleMismatch) {
		slog.Error("vault login refused", "id", r.id, "err", err)
		return fail(http.StatusOK, "The Vault role approvald does not match what this approvald expects, so the request was refused before any secret was read or written. Re-run bootstrap/vault-policies.sh, or update approvald.")
	}
	if err != nil {
		slog.Error("vault login", "id", r.id, "err", err)
		return fail(http.StatusBadGateway, "Vault did not accept the login, so nothing was read or written.")
	}
	// The request's own context: revoke detaches it and sets its own
	// deadline, so it runs even after the browser has gone.
	defer func() {
		if err := s.vault.revoke(ctx, token); err != nil {
			// Not fatal: the role's tokens die within minutes anyway.
			slog.Warn("revoking login token", "id", r.id, "err", err)
		}
	}()

	switch r.kind {
	case kindRead:
		wrappedAt := s.vaultStore.now()
		wrap, err := s.vault.readWrapped(opCtx, token, r.path)
		switch {
		case errors.Is(err, errNotFound):
			return fail(http.StatusOK, fmt.Sprintf("There is no secret at %s.", r.path))
		case errors.Is(err, errRefused):
			return fail(http.StatusOK, fmt.Sprintf("Vault refused the read of %s.", r.path))
		case err != nil:
			slog.Error("vault read", "id", r.id, "err", err)
			return fail(http.StatusBadGateway, "The read failed.")
		}
		s.vaultStore.succeedRead(r.id, wrap, wrappedAt)
		slog.Info("vault read approved", "id", r.id, "path", r.path.String())
		return page{http.StatusOK, "Approved",
			fmt.Sprintf("%s is ready for the requester to collect, once. You can close this page.", r.path), ""}

	case kindMint:
		value, err := r.format.generate()
		if err != nil {
			return fail(http.StatusInternalServerError, "Could not generate a value.")
		}
		err = s.vault.create(opCtx, token, r.path, map[string]string{r.field: value})
		switch {
		case errors.Is(err, errRefused):
			return fail(http.StatusOK, fmt.Sprintf(
				"Vault refused the write. A secret probably already exists at %s, and a mint never overwrites.", r.path))
		case err != nil:
			slog.Error("vault create", "id", r.id, "err", err)
			return fail(http.StatusBadGateway, "The write failed.")
		}
		s.vaultStore.succeedMint(r.id)
		slog.Info("vault mint approved", "id", r.id, "path", r.path.String())
		return page{http.StatusOK, "Created",
			fmt.Sprintf("Created %s with a generated %q. The value was not shown to anyone. You can close this page.",
				r.path, r.field), ""}
	}
	return fail(http.StatusInternalServerError, "Unknown request kind.")
}
