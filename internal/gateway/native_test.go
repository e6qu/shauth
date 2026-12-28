// SPDX-License-Identifier: AGPL-3.0-or-later
package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNativeAccessIsExplicitAndPathBound(t *testing.T) {
	settings := map[string]string{}
	load := func() (*NativeAccess, error) {
		return loadNativeAccess(func(key string) string { return settings[key] }, Config{})
	}
	if access, err := load(); err != nil || access != nil {
		t.Fatal("empty settings must leave session-only access unchanged")
	}
	settings["OIDC_GATEWAY_NATIVE_CLIENT_ID"] = "storage-cli"
	settings["OIDC_GATEWAY_NATIVE_SCOPE"] = "files.manage"
	settings["OIDC_GATEWAY_NATIVE_INTROSPECTION_SECRET"] = strings.Repeat("x", 32)
	for _, paths := range []string{"", "/", "/auth/", "/api", "/api/../", "//outside/", "/api/,", "/api/%2e/"} {
		settings["OIDC_GATEWAY_NATIVE_PATHS"] = paths
		if _, err := load(); err == nil {
			t.Errorf("accepted path list %q", paths)
		}
	}
	settings["OIDC_GATEWAY_NATIVE_PATHS"] = "/api/,/files/"
	a, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if !a.matchesPath("/api/me") || !a.matchesPath("/files/folder/") {
		t.Fatal("missing permitted resource")
	}
	for _, p := range []string{"/", "/apis/me", "/api/../", "/files//home", "/auth/session"} {
		if a.matchesPath(p) {
			t.Errorf("accepted path %s", p)
		}
	}
}

func TestNativeClaimsRequireLiveResourceAndScopes(t *testing.T) {
	a := NativeAccess{ClientID: "storage-cli", Scope: "files.manage"}
	const issuer = "https://auth.example.test"
	const resource = "https://storage.example.test:18443"
	c := accessClaims{Active: true, Iss: issuer, Aud: []string{resource}, ClientID: a.ClientID, TokenUse: "access_token", Scope: "files.manage openid", Sub: "owner", Exp: 120, Nbf: 100}
	if !a.accepts(c, issuer, resource, 100) {
		t.Fatal("valid authorization denied")
	}
	for name, change := range map[string]func(*accessClaims){
		"different issuer":    func(c *accessClaims) { c.Iss = resource },
		"different resource":  func(c *accessClaims) { c.Aud = []string{issuer} },
		"additional audience": func(c *accessClaims) { c.Aud = []string{resource, issuer} },
		"another client":      func(c *accessClaims) { c.ClientID = "other" },
		"no subject":          func(c *accessClaims) { c.Sub = "" },
		"wrong use":           func(c *accessClaims) { c.TokenUse = "refresh_token" },
		"missing identity":    func(c *accessClaims) { c.Scope = "files.manage" },
		"wrong scope":         func(c *accessClaims) { c.Scope = "openid files.manage.extra" },
		"expired":             func(c *accessClaims) { c.Exp = 100 },
		"future":              func(c *accessClaims) { c.Nbf = 101 },
		"inactive":            func(c *accessClaims) { c.Active = false },
	} {
		invalid := c
		change(&invalid)
		if a.accepts(invalid, issuer, resource, 100) {
			t.Error(name)
		}
	}
}

func TestNativeRejectionNeverFallsThroughToCookies(t *testing.T) {
	server := Server{config: Config{Native: &NativeAccess{Prefixes: []string{"/api/"}}}}
	handler := server.protectedUpstream()
	for _, tc := range []struct{ path, header string }{{"/api/me", "Basic other"}, {"/private", "Bearer other"}, {"/api/me", "Bearer"}} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", tc.header)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
			t.Errorf("wrong status %d", rec.Code)
		}
	}
}
