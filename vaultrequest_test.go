package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeVault stands in for Vault with the approvald role's policy applied:
// reads and writes on kv/data must be wrapped for at most 5m
// (max_wrapping_ttl), a write to an existing key is refused (create
// without update), and a revoked token stops working. If approvald broke
// any of those, these tests see what Vault would do.
//
// It is stricter than Vault in one place: a login started without a
// client_nonce cannot complete. Vault makes the nonce optional, but it
// is what makes a leaked state and code useless, so approvald must send
// one.
type fakeVault struct {
	mu             sync.Mutex
	secrets        map[string]map[string]string // kv/data path -> data
	allowRedirect  string
	states         map[string]string // state -> client_nonce
	tokens         map[string]int    // live login tokens -> uses left
	nextID         int
	dataCalls      int // authenticated kv calls
	revoked        []string
	wrapped        map[string]string // wrap token -> kv/data path read
	lastCreateBody map[string]any
	// identityPolicies are added to every login token, as an identity
	// policy on the logging-in entity would be.
	identityPolicies []string
	loginPolicy      string
	// roleUses is the role's token_num_uses: what a login token is
	// issued with and reports.
	roleUses int
	// onRead runs as a read is answered, for a test that needs time to
	// pass during the call.
	onRead func()
}

func newFakeVault(t *testing.T) (*fakeVault, *httptest.Server) {
	fv := &fakeVault{
		secrets:     map[string]map[string]string{},
		states:      map[string]string{},
		tokens:      map[string]int{},
		wrapped:     map[string]string{},
		roleUses:    tokenUses,
		loginPolicy: "approvald-request",
	}
	srv := httptest.NewServer(http.HandlerFunc(fv.serve))
	t.Cleanup(srv.Close)
	return fv, srv
}

func (fv *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	reply := func(code int, v any) {
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case p == "auth/oidc/oidc/auth_url" && r.Method == http.MethodPost:
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["role"] != "approvald" || in["redirect_uri"] != fv.allowRedirect {
			reply(200, map[string]any{"data": map[string]string{"auth_url": ""}})
			return
		}
		if in["client_nonce"] == "" {
			reply(400, map[string]any{"errors": []string{"this fake requires a client_nonce"}})
			return
		}
		fv.nextID++
		state := fmt.Sprintf("state-%d", fv.nextID)
		fv.states[state] = in["client_nonce"]
		reply(200, map[string]any{"data": map[string]string{
			"auth_url": "https://auth.example/authorize?client_id=vault&state=" + state}})

	case p == "auth/oidc/oidc/callback" && r.Method == http.MethodGet:
		q := r.URL.Query()
		nonce, ok := fv.states[q.Get("state")]
		if !ok || nonce != q.Get("client_nonce") || q.Get("code") != "good-code" {
			reply(400, map[string]any{"errors": []string{"login failed"}})
			return
		}
		delete(fv.states, q.Get("state"))
		fv.nextID++
		tok := fmt.Sprintf("login-token-%d", fv.nextID)
		fv.tokens[tok] = fv.roleUses
		reply(200, map[string]any{"auth": map[string]any{
			"client_token": tok, "token_policies": []string{fv.loginPolicy},
			"identity_policies": fv.identityPolicies, "num_uses": fv.roleUses}})

	case p == "auth/token/revoke-self":
		tok := r.Header.Get("X-Vault-Token")
		if !fv.use(tok) {
			reply(403, nil)
			return
		}
		delete(fv.tokens, tok)
		fv.revoked = append(fv.revoked, tok)
		reply(204, nil)

	case strings.HasPrefix(p, "kv/data/"):
		if !fv.use(r.Header.Get("X-Vault-Token")) {
			reply(403, nil)
			return
		}
		fv.dataCalls++
		// The policy's max_wrapping_ttl of 5m: unwrapped, or wrapped for
		// longer, is refused outright.
		if ttl, err := strconv.Atoi(r.Header.Get("X-Vault-Wrap-TTL")); err != nil || ttl <= 0 || ttl > 300 {
			reply(403, nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if fv.onRead != nil {
				fv.onRead()
			}
			if _, ok := fv.secrets[p]; !ok {
				reply(404, nil)
				return
			}
			fv.nextID++
			wt := fmt.Sprintf("wrap-token-%d", fv.nextID)
			fv.wrapped[wt] = p
			reply(200, map[string]any{"wrap_info": map[string]string{"token": wt}})
		case http.MethodPost:
			// create but not update: an existing key needs update.
			if _, ok := fv.secrets[p]; ok {
				reply(403, nil)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			fv.lastCreateBody = body
			data := map[string]string{}
			for k, v := range body["data"].(map[string]any) {
				data[k] = v.(string)
			}
			fv.secrets[p] = data
			reply(200, map[string]any{"wrap_info": map[string]string{"token": "discarded"}})
		}
	default:
		reply(404, nil)
	}
}

// use spends one of a token's uses, as Vault does before it checks
// anything else, and reports whether the token could make the call. The
// role allows tokenUses; a token that has spent them is gone.
func (fv *fakeVault) use(tok string) bool {
	left, ok := fv.tokens[tok]
	if !ok {
		return false
	}
	if left <= 1 {
		delete(fv.tokens, tok)
	} else {
		fv.tokens[tok] = left - 1
	}
	return true
}

type vaultHarness struct {
	t     *testing.T
	fv    *fakeVault
	svc   service
	srv   *httptest.Server
	now   time.Time
	httpc *http.Client
}

func newVaultHarness(t *testing.T) *vaultHarness {
	t.Helper()
	fv, vsrv := newFakeVault(t)
	h := &vaultHarness{t: t, fv: fv, now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	vs := newVaultStore()
	vs.now = func() time.Time { return h.now }
	h.svc = service{s: &server{
		store:         newStore(),
		baseURL:       "https://approve.example.com",
		registerToken: "secret",
		client:        http.DefaultClient,
		vaultStore:    vs,
		vault:         &vaultClient{addr: vsrv.URL, client: vsrv.Client()},
	}}
	fv.allowRedirect = "https://approve.example.com/vault/callback"
	hdl, err := handlerWith(h.svc)
	if err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(hdl)
	t.Cleanup(h.srv.Close)
	h.httpc = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return h
}

func (h *vaultHarness) do(method, path, bearer string, form url.Values) (int, string, http.Header) {
	h.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, h.srv.URL+path, body)
	if err != nil {
		h.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := h.httpc.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

type registered struct {
	ID           string `json:"id"`
	ApproveURL   string `json:"approve_url"`
	CollectToken string `json:"collect_token"`
}

func (h *vaultHarness) register(form url.Values) registered {
	h.t.Helper()
	code, body, _ := h.do("POST", "/vault/requests", "secret", form)
	if code != 200 {
		h.t.Fatalf("register: %d %s", code, body)
	}
	var reg registered
	if err := json.Unmarshal([]byte(body), &reg); err != nil {
		h.t.Fatal(err)
	}
	return reg
}

// approvePath is the approve URL's path, as the person's browser asks.
func (reg registered) approvePath() string {
	return strings.TrimPrefix(reg.ApproveURL, "https://approve.example.com")
}

// started is a login in progress: the OIDC state Vault issued, which
// the login carries back to the callback, and the cookie the approving
// browser was given.
type started struct {
	state  string
	cookie *http.Cookie
}

// login presses approve, as the person's browser does.
func (h *vaultHarness) login(reg registered) started {
	h.t.Helper()
	code, body, hdr := h.do("POST", reg.approvePath()+"/approve", "", nil)
	if code != http.StatusSeeOther {
		h.t.Fatalf("approve: got %d %s, want 303", code, body)
	}
	u, err := url.Parse(hdr.Get("Location"))
	if err != nil || u.Host != "auth.example" {
		h.t.Fatalf("approve redirected to %q, not the login", hdr.Get("Location"))
	}
	var cookie *http.Cookie
	for _, c := range (&http.Response{Header: hdr}).Cookies() {
		if c.Name == "approvald_login" {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.Path != "/vault/callback" || cookie.SameSite != http.SameSiteLaxMode || !cookie.Secure {
		h.t.Fatalf("approve set no usable binding cookie: %+v", cookie)
	}
	return started{state: u.Query().Get("state"), cookie: cookie}
}

// callback returns from the login in the browser that started it.
func (h *vaultHarness) callback(st started, code string) (int, string) {
	h.t.Helper()
	return h.callbackWith(st.cookie, url.Values{"state": {st.state}, "code": {code}})
}

// callbackWith returns from a login with the given query and cookie -
// nil for a browser that never saw the approval page.
func (h *vaultHarness) callbackWith(cookie *http.Cookie, q url.Values) (int, string) {
	h.t.Helper()
	req, err := http.NewRequest("GET", h.srv.URL+"/vault/callback?"+q.Encode(), nil)
	if err != nil {
		h.t.Fatal(err)
	}
	if cookie != nil {
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	resp, err := h.httpc.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type vaultOutcome struct {
	Status    string `json:"status"`
	WrapToken string `json:"wrap_token"`
	Message   string `json:"message"`
}

func (h *vaultHarness) collect(reg registered, bearer string) (int, vaultOutcome) {
	h.t.Helper()
	code, body, _ := h.do("GET", "/vault/requests/"+reg.ID+"/result", bearer, nil)
	var res vaultOutcome
	if code == http.StatusOK {
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			h.t.Fatalf("collect: undecodable result %q: %v", body, err)
		}
	}
	return code, res
}

func TestVaultReadIsHandedOverOnceAndTheLoginRevoked(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/paperless/config"] = map[string]string{"password": "hunter2"}

	reg := h.register(url.Values{"kind": {"read"}, "path": {"paperless/config"}})
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "pending" {
		t.Fatalf("before approval: status %q, want pending", res.Status)
	}

	state := h.login(reg)
	if code, body := h.callback(state, "good-code"); code != 200 {
		t.Fatalf("callback: %d %s", code, body)
	}

	_, res := h.collect(reg, reg.CollectToken)
	if res.Status != "done" || h.fv.wrapped[res.WrapToken] != "kv/data/paperless/config" {
		t.Fatalf("first collect: %+v; want done with a wrapping token for the secret", res)
	}
	if _, again := h.collect(reg, reg.CollectToken); again.Status != "collected" || again.WrapToken != "" {
		t.Fatalf("second collect: %+v; the wrapping token must be handed over only once", again)
	}
	if len(h.fv.revoked) != 1 || len(h.fv.tokens) != 0 {
		t.Fatalf("login token not revoked: revoked=%v live=%v", h.fv.revoked, h.fv.tokens)
	}
}

func TestVaultMintWritesAGeneratedValueCreateOnly(t *testing.T) {
	h := newVaultHarness(t)
	reg := h.register(url.Values{"kind": {"mint"}, "path": {"newapp/db"}, "field": {"password"}})
	if code, body := h.callback(h.login(reg), "good-code"); code != 200 {
		t.Fatalf("callback: %d %s", code, body)
	}
	got := h.fv.secrets["kv/data/newapp/db"]["password"]
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(got) {
		t.Fatalf("minted value %q is not 32 random bytes in hex", got)
	}
	if opts, _ := h.fv.lastCreateBody["options"].(map[string]any); opts["cas"] != float64(0) {
		t.Errorf("write did not ask for create-only (cas=0): %v", h.fv.lastCreateBody["options"])
	}
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "done" || res.WrapToken != "" {
		t.Errorf("mint result %+v; want done and no token - a mint hands nothing over", res)
	}
	if len(h.fv.revoked) != 1 {
		t.Errorf("login token not revoked")
	}
}

// A failure after login must still revoke the token it got.
func TestVaultFailuresStillRevokeTheLogin(t *testing.T) {
	cases := map[string]struct {
		form     url.Values
		existing string
	}{
		"mint over an existing secret": {
			url.Values{"kind": {"mint"}, "path": {"app/db"}, "field": {"password"}},
			"kv/data/app/db",
		},
		"read of nothing": {
			url.Values{"kind": {"read"}, "path": {"nothing/here"}},
			"",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newVaultHarness(t)
			if tc.existing != "" {
				h.fv.secrets[tc.existing] = map[string]string{"password": "original"}
			}
			reg := h.register(tc.form)
			h.callback(h.login(reg), "good-code")
			if _, res := h.collect(reg, reg.CollectToken); res.Status != "failed" || res.Message == "" || res.WrapToken != "" {
				t.Errorf("result %+v; want failed, with a reason and no token", res)
			}
			if h.fv.dataCalls != 1 {
				t.Errorf("%d Vault data calls, want the one that failed", h.fv.dataCalls)
			}
			if tc.existing != "" && h.fv.secrets[tc.existing]["password"] != "original" {
				t.Errorf("existing secret was overwritten")
			}
			if len(h.fv.revoked) != 1 {
				t.Errorf("login token not revoked after a failure")
			}
		})
	}
}

func TestVaultResultNeedsThatRequestsCollectToken(t *testing.T) {
	h := newVaultHarness(t)
	a := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	b := h.register(url.Values{"kind": {"read"}, "path": {"b"}})

	if code, _ := h.collect(a, ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d, want 401", code)
	}
	for name, tok := range map[string]string{"wrong": "nope", "another request's": b.CollectToken, "the approve link's": strings.TrimPrefix(a.approvePath(), "/v/"+a.ID+"/")} {
		if code, _ := h.collect(a, tok); code != http.StatusNotFound {
			t.Errorf("%s token: %d, want 404", name, code)
		}
	}
}

// The confirmation page is a GET, which link previews and prefetchers
// issue freely: it must not touch Vault, and must describe the request
// as registered.
func TestVaultConfirmPageDescribesTheRequestAndDoesNothing(t *testing.T) {
	h := newVaultHarness(t)
	reg := h.register(url.Values{"kind": {"read"}, "path": {"authelia/keys"}})
	code, body, _ := h.do("GET", reg.approvePath(), "", nil)
	if code != 200 || !strings.Contains(body, "kv/authelia/keys") {
		t.Fatalf("confirm page: %d %s", code, body)
	}
	if len(h.fv.states) != 0 || h.fv.dataCalls != 0 {
		t.Error("opening the confirmation page touched Vault")
	}
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "pending" {
		t.Errorf("status %q after a GET, want pending", res.Status)
	}
}

func TestVaultDenyEndsTheRequest(t *testing.T) {
	h := newVaultHarness(t)
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	state := h.login(reg) // a login started, then abandoned for deny
	if code, _, _ := h.do("POST", reg.approvePath()+"/deny", "", nil); code != 200 {
		t.Fatalf("deny: %d", code)
	}
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "denied" {
		t.Errorf("status %q, want denied", res.Status)
	}
	if code, _, _ := h.do("POST", reg.approvePath()+"/approve", "", nil); code != http.StatusGone {
		t.Errorf("approve after deny: %d, want 410", code)
	}
	if code, _ := h.callback(state, "good-code"); code != http.StatusNotFound {
		t.Errorf("the abandoned login's callback: %d, want 404", code)
	}
	if h.fv.dataCalls != 0 {
		t.Error("a denied request reached Vault")
	}
}

func TestVaultCallbackActsOnce(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	state := h.login(reg)
	h.callback(state, "good-code")
	if code, _ := h.callback(state, "good-code"); code != http.StatusNotFound {
		t.Errorf("replayed callback: %d, want 404", code)
	}
	if h.fv.dataCalls != 1 {
		t.Errorf("%d reads, want 1", h.fv.dataCalls)
	}
}

func TestVaultLoginThatDidNotCompleteDoesNothing(t *testing.T) {
	h := newVaultHarness(t)
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	state := h.login(reg)
	// With a code that would otherwise succeed: an error from the login
	// means nothing happens, whatever else the redirect carries.
	code, body := h.callbackWith(state.cookie, url.Values{
		"state": {state.state}, "code": {"good-code"}, "error": {"access_denied"}})
	if code != 200 {
		t.Errorf("callback: %d %s", code, body)
	}
	if h.fv.dataCalls != 0 || len(h.fv.tokens) != 0 {
		t.Error("a login that did not complete reached Vault")
	}
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "failed" {
		t.Errorf("status %q, want failed", res.Status)
	}
}

func TestVaultRequestExpires(t *testing.T) {
	h := newVaultHarness(t)
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	state := h.login(reg)
	h.now = h.now.Add(requestTTL + time.Second)

	if code, _, _ := h.do("GET", reg.approvePath(), "", nil); code != http.StatusGone {
		t.Errorf("confirm page after expiry: %d, want 410", code)
	}
	if code, _ := h.callback(state, "good-code"); code != http.StatusGone {
		t.Errorf("a login finished after expiry: %d, want 410", code)
	}
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "expired" {
		t.Errorf("status %q, want expired", res.Status)
	}
}

func TestVaultRedirectVaultDoesNotAllowIsReported(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.allowRedirect = "https://somewhere.else/callback"
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	if code, _, _ := h.do("POST", reg.approvePath()+"/approve", "", nil); code != http.StatusBadGateway {
		t.Errorf("approve: %d, want 502", code)
	}
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "pending" {
		t.Errorf("status %q, want still pending so approve can be retried", res.Status)
	}
}

func TestVaultRegisterRejectsBadRequests(t *testing.T) {
	h := newVaultHarness(t)
	for name, form := range map[string]url.Values{
		"climbing out":       {"kind": {"read"}, "path": {"../sys/policy"}},
		"empty segment":      {"kind": {"read"}, "path": {"a//b"}},
		"leading slash":      {"kind": {"read"}, "path": {"/a"}},
		"query smuggling":    {"kind": {"read"}, "path": {"a?list=true"}},
		"mint without field": {"kind": {"mint"}, "path": {"a"}},
		"read with a field":  {"kind": {"read"}, "path": {"a"}, "field": {"x"}},
		"unknown kind":       {"kind": {"delete"}, "path": {"a"}},
	} {
		if code, body, _ := h.do("POST", "/vault/requests", "secret", form); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, body)
		}
	}
	if code, _, _ := h.do("POST", "/vault/requests", "wrong", url.Values{"kind": {"read"}, "path": {"a"}}); code != http.StatusUnauthorized {
		t.Errorf("wrong register token: %d, want 401", code)
	}
}

// Someone holding the approve link presses approve themselves and sends
// the person the bare login URL. The person logs in and lands on the
// callback without ever having seen the request - so nothing may happen.
func TestVaultLoginFromAnotherBrowserApprovesNothing(t *testing.T) {
	for name, cookie := range map[string]*http.Cookie{
		"no cookie":    nil,
		"wrong cookie": {Name: "approvald_login", Value: "forged"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newVaultHarness(t)
			h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
			reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
			st := h.login(reg) // the attacker's browser

			code, body := h.callbackWith(cookie, url.Values{"state": {st.state}, "code": {"good-code"}})
			if code != http.StatusForbidden {
				t.Errorf("callback in another browser: got %d %s, want 403", code, body)
			}
			if h.fv.dataCalls != 0 || len(h.fv.tokens) != 0 {
				t.Error("a login from another browser reached Vault")
			}
			if _, res := h.collect(reg, reg.CollectToken); res.Status != "failed" || res.Message == "" {
				t.Errorf("result %+v; the requester should hear it failed, and why", res)
			}
		})
	}
}

// External Secrets and human approvals use separate policies. An inherited
// identity policy also changes the privileges of an otherwise valid login.
func TestVaultLoginWithUnexpectedPoliciesIsRevokedUnused(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		inherited    []string
	}{
		{"workload policy", "approvald", nil},
		{"identity policy", "approvald-request", []string{"admin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newVaultHarness(t)
			h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
			h.fv.loginPolicy = tc.policy
			h.fv.identityPolicies = tc.inherited
			reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
			h.callback(h.login(reg), "good-code")
			if _, res := h.collect(reg, reg.CollectToken); res.Status != "failed" {
				t.Errorf("result %+v, want failed", res)
			}
			if h.fv.dataCalls != 0 {
				t.Error("a token with unexpected policies was used")
			}
			if len(h.fv.revoked) != 1 || len(h.fv.tokens) != 0 {
				t.Error("a token with unexpected policies was not revoked")
			}
		})
	}
}

// Vault expires a wrapping token after readWrapTTL. Handing over a dead
// one would make the requester's unwrap fail as if it had been stolen.
func TestVaultReadNotCollectedInTimeIsReportedExpired(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	h.callback(h.login(reg), "good-code")
	h.now = h.now.Add(readWrapTTL + time.Second)
	_, res := h.collect(reg, reg.CollectToken)
	if res.Status != "failed" || res.WrapToken != "" || res.Message == "" {
		t.Errorf("late collect: %+v; want failed, with a reason and no token", res)
	}
}

// A failed call to Vault must not log the URL: the login callback's
// carries the state, code and client_nonce, enough to finish the login.
func TestVaultTransportErrorsDoNotCarryTheURL(t *testing.T) {
	v := &vaultClient{addr: "http://127.0.0.1:1", client: &http.Client{Timeout: time.Second}}
	_, err := v.login(t.Context(), "STATE123", "CODE456", "NONCE789")
	if err == nil {
		t.Fatal("expected a connection error")
	}
	for _, secret := range []string{"STATE123", "CODE456", "NONCE789"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q contains %s", err, secret)
		}
	}
}

// The approval link of a read that was approved and then not collected
// still belongs to a decided request: reopening it, or pressing deny,
// is answered "already decided", not "expired" - the request was
// approved, whatever has happened to its wrapping token since.
func TestVaultApprovedReadStaysDecidedPastBothDeadlines(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	h.callback(h.login(reg), "good-code")
	// Past both deadlines - the wrap's and the time to approve - so this
	// fails if either is read as the request having expired.
	h.now = h.now.Add(requestTTL + readWrapTTL + time.Second)

	token := strings.TrimPrefix(reg.approvePath(), "/v/"+reg.ID+"/")
	if err := h.svc.s.vaultStore.deny(reg.ID, token); !errors.Is(err, errAlreadyDecided) {
		t.Errorf("deny on an approved read after its wrap lapsed = %v, want errAlreadyDecided", err)
	}
}

// Pressing approve on a request already decided is refused before any
// call to Vault, which would otherwise open an OIDC state for nothing.
func TestVaultApprovingADecidedRequestDoesNotReachVault(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	h.callback(h.login(reg), "good-code")
	// The nextID comparison below is what catches a call to Vault: nextID
	// counts everything the fake issues, auth_url states included. The 410
	// alone would pass without vaultDecide's peekOpen check, since
	// startLogin refuses a decided request too.
	issued := h.fv.nextID

	code, _, _ := h.do("POST", reg.approvePath()+"/approve", "", nil)
	if code != http.StatusGone {
		t.Errorf("approve on a decided request: got %d, want 410", code)
	}
	if h.fv.nextID != issued {
		t.Error("approve on a decided request started a Vault login")
	}
}

// A role whose token budget differs from the one this code spends is a
// drift between the two repos. The login is refused and revoked before
// it is used, rather than failing at the revoke.
func TestVaultLoginFromAMismatchedRoleIsRevokedUnused(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
	h.fv.roleUses = tokenUses + 1
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	h.callback(h.login(reg), "good-code")
	if _, res := h.collect(reg, reg.CollectToken); res.Status != "failed" || res.WrapToken != "" {
		t.Errorf("result %+v, want failed with no token", res)
	}
	if h.fv.dataCalls != 0 {
		t.Errorf("%d data calls with a mismatched role's token, want 0", h.fv.dataCalls)
	}
	if len(h.fv.revoked) != 1 || len(h.fv.tokens) != 0 {
		t.Errorf("revoked %d tokens, %d still live; want 1 revoked, 0 live", len(h.fv.revoked), len(h.fv.tokens))
	}
}

// Vault starts a wrapping token's TTL when it answers the read, so the
// expiry approvald keeps counts from before the call, not from when the
// answer is recorded. A read that takes a while must not have its token
// handed over after Vault has expired it.
func TestVaultWrapExpiryCountsFromBeforeTheRead(t *testing.T) {
	h := newVaultHarness(t)
	h.fv.secrets["kv/data/a"] = map[string]string{"k": "v"}
	h.fv.onRead = func() { h.now = h.now.Add(10 * time.Second) } // a slow read
	reg := h.register(url.Values{"kind": {"read"}, "path": {"a"}})
	h.callback(h.login(reg), "good-code")

	h.now = h.now.Add(readWrapTTL - 5*time.Second) // past Vault's expiry, not past the answer's
	if _, res := h.collect(reg, reg.CollectToken); res.WrapToken != "" {
		t.Errorf("collect handed over a wrapping token Vault had already expired: %+v", res)
	}
}
