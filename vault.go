package main

// The Vault calls this service makes, behind its own small API.
//
// approvald holds no Vault credential. Every authenticated call here uses
// the token a person's OIDC login just produced, through the `approvald`
// role, whose policy (bootstrap/vault-policies.sh in the homelab repo)
// allows exactly what this file does:
//
//   - read on the kv mount, only response-wrapped (max_wrapping_ttl). That
//     keeps secrets out of this process's memory, logs and pages by
//     construction - but it is not protection against a compromised
//     approvald, which holds the wrapping token and could unwrap it;
//   - create, not update, on the kv mount, so a mint can never overwrite;
//   - update on auth/token/revoke-self. The role drops the default
//     policy, which is where that grant normally comes from, and without
//     it every revoke here would be refused.
//
// The role's tokens also expire after two minutes and two uses, so a
// token whose revoke failed is dead soon after regardless.
//
// login checks the policies a token actually carries, because the role
// cannot guarantee them alone: identity policies on Chris's entity, or a
// group it belongs to, are added to every token that entity logs in for,
// whatever the role says.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// The auth mount and role a login goes through. The role, not this
	// service, decides what the resulting token may do.
	oidcMount = "oidc"
	oidcRole  = "approvald"
	// The approvald policy belongs to the Kubernetes service account.
	oidcPolicy = "approvald-request"

	// The KV v2 mount secrets live under.
	kvMount = "kv"

	// How long a read's wrapping token can wait to be unwrapped. Must not
	// exceed the role policy's max_wrapping_ttl, or Vault refuses the read.
	readWrapTTL = 5 * time.Minute

	// A mint's write response is wrapped only because the policy demands
	// wrapping on the whole path; nothing ever unwraps it.
	mintWrapTTL = time.Minute

	// tokenUses is the approvald role's token_num_uses, set in the homelab
	// repo's bootstrap/vault-policies.sh. Every approval spends exactly
	// that: the one operation, then the revoke. login refuses a token with
	// any other budget, so a role changed on one side fails at the first
	// approval rather than at a revoke; the test fake spends it as Vault
	// does, so a third call with the token fails the tests.
	tokenUses = 2

	// The revoke gets a deadline of its own, so a slow login and operation
	// cannot use up the time it needs.
	revokeTimeout = 5 * time.Second

	// drainLimit bounds how much of a response body is read just so its
	// connection can be reused; past it, a new connection is cheaper.
	drainLimit = 64 << 10
)

// wrapTTLHeader is a wrap TTL as Vault's header takes it, in seconds.
func wrapTTLHeader(d time.Duration) http.Header {
	return http.Header{"X-Vault-Wrap-TTL": {strconv.Itoa(int(d.Seconds()))}}
}

var (
	// errNotFound is Vault's 404. On a read it means no secret is there.
	errNotFound = errors.New("vault: not found")
	// errRefused is Vault saying no to an authenticated call. For a mint
	// that almost always means the secret already exists: the policy
	// grants create, and writing an existing key needs update.
	errRefused = errors.New("vault refused the operation")
	// errRedirectNotAllowed is Vault's empty auth_url, which is how it
	// answers a redirect_uri the role does not list.
	errRedirectNotAllowed = errors.New("vault did not accept the callback URL; check the approvald role's allowed_redirect_uris")
	// errUnexpectedPolicies means the login token differs from the dedicated
	// human approval policy, including through an inherited identity policy.
	errUnexpectedPolicies = errors.New("the login token must carry only the " + oidcPolicy + " policy")
	// errRoleMismatch is a login token whose limits differ from what this
	// code was written against: the role and tokenUses have drifted apart.
	errRoleMismatch = errors.New("the approvald role does not match this version of approvald")
)

type vaultClient struct {
	addr   string
	client *http.Client
}

// authURL starts an OIDC login and returns where to send the person, and
// the state Vault will hand back to the callback.
func (v *vaultClient) authURL(ctx context.Context, redirectURI, clientNonce string) (authURL, state string, err error) {
	var out struct {
		Data struct {
			AuthURL string `json:"auth_url"`
		} `json:"data"`
	}
	body := map[string]string{"role": oidcRole, "redirect_uri": redirectURI, "client_nonce": clientNonce}
	if err := v.do(ctx, http.MethodPost, "auth/"+oidcMount+"/oidc/auth_url", "", nil, body, &out); err != nil {
		return "", "", err
	}
	if out.Data.AuthURL == "" {
		return "", "", errRedirectNotAllowed
	}
	u, err := url.Parse(out.Data.AuthURL)
	if err != nil {
		return "", "", fmt.Errorf("parsing auth_url: %w", err)
	}
	state = u.Query().Get("state")
	if state == "" {
		return "", "", errors.New("auth_url carries no state")
	}
	return out.Data.AuthURL, state, nil
}

// login completes the OIDC login and returns the resulting token, if it
// matches the approvald role this code was written against: only oidcPolicy,
// with no identity policies (errUnexpectedPolicies
// otherwise), and tokenUses uses (errRoleMismatch otherwise). It tries
// to revoke a token it refuses before returning; if that revoke fails,
// the failure is joined to the refusal.
func (v *vaultClient) login(ctx context.Context, state, code, clientNonce string) (string, error) {
	q := url.Values{"state": {state}, "code": {code}, "client_nonce": {clientNonce}}
	var out struct {
		Auth struct {
			ClientToken      string   `json:"client_token"`
			TokenPolicies    []string `json:"token_policies"`
			IdentityPolicies []string `json:"identity_policies"`
			NumUses          int      `json:"num_uses"`
		} `json:"auth"`
	}
	if err := v.do(ctx, http.MethodGet, "auth/"+oidcMount+"/oidc/callback?"+q.Encode(), "", nil, nil, &out); err != nil {
		return "", err
	}
	if out.Auth.ClientToken == "" {
		return "", errors.New("login returned no token")
	}
	refuse := func(why error) (string, error) {
		if err := v.revoke(ctx, out.Auth.ClientToken); err != nil {
			return "", errors.Join(why, fmt.Errorf("revoking it: %w", err))
		}
		return "", why
	}
	if !slices.Equal(out.Auth.TokenPolicies, []string{oidcPolicy}) || len(out.Auth.IdentityPolicies) > 0 {
		return refuse(errUnexpectedPolicies)
	}
	if out.Auth.NumUses != tokenUses {
		return refuse(fmt.Errorf("%w: the login token allows %d uses, and an approval spends exactly %d",
			errRoleMismatch, out.Auth.NumUses, tokenUses))
	}
	return out.Auth.ClientToken, nil
}

// readWrapped reads the secret at path and returns a wrapping token for
// it. The secret itself never reaches this process.
func (v *vaultClient) readWrapped(ctx context.Context, token string, path secretPath) (string, error) {
	var out struct {
		WrapInfo struct {
			Token string `json:"token"`
		} `json:"wrap_info"`
	}
	if err := v.do(ctx, http.MethodGet, path.dataPath(), token, wrapTTLHeader(readWrapTTL), nil, &out); err != nil {
		return "", err
	}
	if out.WrapInfo.Token == "" {
		return "", errors.New("read was not wrapped")
	}
	return out.WrapInfo.Token, nil
}

// create writes data as a new secret at path. cas=0 asks KV for
// create-only; the policy's lack of update is what guarantees it.
func (v *vaultClient) create(ctx context.Context, token string, path secretPath, data map[string]string) error {
	body := map[string]any{"data": data, "options": map[string]any{"cas": 0}}
	return v.do(ctx, http.MethodPost, path.dataPath(), token, wrapTTLHeader(mintWrapTTL), body, nil)
}

// revoke ends a login token's life now rather than at its TTL, on a
// deadline of its own: it must run even when the caller's has run out.
func (v *vaultClient) revoke(ctx context.Context, token string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	defer cancel()
	return v.do(ctx, http.MethodPost, "auth/token/revoke-self", token, nil, nil, nil)
}

// do makes one Vault API call. Neither Vault's error bodies nor the
// request URL go into a returned error: the body can echo request
// details, and the login callback's URL carries the OIDC state, code and
// client_nonce - enough, on a failed call, for whoever reads the log to
// finish the login themselves.
func (v *vaultClient) do(ctx context.Context, method, path, token string, hdr http.Header, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(v.addr, "/")+"/v1/"+path, body)
	if err != nil {
		return err
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("vault %s %s: %w", method, strings.SplitN(path, "?", 2)[0], err)
	}
	// Drained before closing, so the connection can be reused - up to a
	// bound, since a body that large is not one to wait for.
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainLimit))
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode == http.StatusForbidden:
		return errRefused
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return fmt.Errorf("vault answered %s", resp.Status)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decoding vault response: %w", err)
	}
	return nil
}
