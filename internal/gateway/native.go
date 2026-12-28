// SPDX-License-Identifier: AGPL-3.0-or-later
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NativeAccess is specific to one resource server. Browser applications
// without an explicit configuration retain their session-only policy.
type NativeAccess struct {
	ClientID, Secret, Scope string
	Prefixes                []string
}

func loadNativeAccess(getenv func(string) string, c Config) (*NativeAccess, error) {
	id := getenv("OIDC_GATEWAY_NATIVE_CLIENT_ID")
	secret := getenv("OIDC_GATEWAY_NATIVE_INTROSPECTION_SECRET")
	scope := getenv("OIDC_GATEWAY_NATIVE_SCOPE")
	paths := getenv("OIDC_GATEWAY_NATIVE_PATHS")
	if id == "" && secret == "" && scope == "" && paths == "" {
		return nil, nil
	}
	if !regexp.MustCompile("^[a-z][a-z0-9-]{2,127}$").MatchString(id) || id == c.ClientID ||
		len(secret) < 32 || strings.ContainsAny(secret, "\r\n\x00") || secret == c.ClientSecret || secret == c.CookieSecret ||
		!regexp.MustCompile("^[a-z][a-z0-9._:-]{1,127}$").MatchString(scope) || slices.Contains([]string{"openid", "offline_access", "offline"}, scope) {
		return nil, fmt.Errorf("native API access requires a separate public client, introspection secret and resource scope")
	}
	prefixes := strings.Split(paths, ",")
	for _, prefix := range prefixes {
		if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || prefix == "/" || strings.HasPrefix(prefix, "/auth/") || path.Clean(prefix)+"/" != prefix || strings.ContainsAny(prefix, "?#%\\ \t\r\n") {
			return nil, fmt.Errorf("OIDC_GATEWAY_NATIVE_PATHS requires comma-separated absolute directory paths outside /auth/")
		}
	}
	return &NativeAccess{ClientID: id, Secret: secret, Scope: scope, Prefixes: prefixes}, nil
}

type accessClaims struct {
	Active   bool
	Iss      string
	Aud      []string
	ClientID string `json:"client_id"`
	TokenUse string `json:"token_use"`
	Scope    string
	Sub      string
	Exp, Nbf int64
}

func (a *NativeAccess) accepts(c accessClaims, issuer, audience string, now int64) bool {
	scopes := strings.Fields(c.Scope)
	return c.Active && c.TokenUse == "access_token" && c.Iss == issuer && c.Sub != "" &&
		c.ClientID == a.ClientID && slices.Equal(c.Aud, []string{audience}) &&
		c.Exp > now && c.Nbf <= now && slices.Contains(scopes, a.Scope) && slices.Contains(scopes, "openid")
}

// The resource credential is sent only to the configured Shauth issuer.
// Introspect every request so global logout and account disablement take effect.
func (a *NativeAccess) authorize(ctx context.Context, client *http.Client, config Config, token string, now func() time.Time) (bool, error) {
	endpoint := config.Issuer.ResolveReference(&url.URL{Path: "/oauth2/introspect"})
	body := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(body.Encode()))
	if err != nil {
		return false, err
	}
	req.SetBasicAuth(a.ClientID, a.Secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("introspection returned HTTP %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return false, fmt.Errorf("cannot read token metadata")
	}
	var claims accessClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return false, err
	}
	return a.accepts(claims, config.Issuer.String(), config.PublicURL.Scheme+"://"+config.PublicURL.Host, now().Unix()), nil
}

func (a *NativeAccess) matchesPath(value string) bool {
	return path.Clean(value) == strings.TrimSuffix(value, "/") && !strings.ContainsAny(value, "\\\x00") &&
		slices.ContainsFunc(a.Prefixes, func(prefix string) bool { return strings.HasPrefix(value, prefix) })
}

func (server *Server) protectedUpstream() http.Handler {
	browser := server.requireSession(server.proxy)
	access := server.config.Native
	if access == nil {
		return browser
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// This path is for an upstream with its own bearer authentication. It
	// must never mint or consume browser cookies on behalf of an API caller.
	api := newUpstreamProxy(server.config)
	rewrite := api.Rewrite
	api.Rewrite = func(r *httputil.ProxyRequest) {
		rewrite(r)
		r.Out.Header.Del("Cookie")
		r.Out.Header.Set("Authorization", r.In.Header.Get("Authorization"))
	}
	api.ModifyResponse = func(res *http.Response) error {
		res.Header.Del("Set-Cookie")
		res.Header.Set("Cache-Control", "no-store")
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		if len(values) == 0 {
			browser.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		parts := strings.Fields(values[0])
		if len(values) != 1 || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) > 16384 ||
			!access.matchesPath(r.URL.Path) {
			rejectNative(w)
			return
		}
		ok, err := access.authorize(r.Context(), client, server.config, parts[1], server.now)
		if err != nil {
			http.Error(w, "OAuth token validation unavailable", http.StatusServiceUnavailable)
			return
		}
		if !ok {
			rejectNative(w)
			return
		}
		api.ServeHTTP(w, r)
	})
}

func rejectNative(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	http.Error(w, "A valid access token for this API is required", http.StatusUnauthorized)
}
