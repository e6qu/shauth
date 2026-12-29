// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSignedValidationDeadline(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value         string
		invalid, live bool
	}{
		{`{}`, false, false},
		{`{"validation_until":null}`, false, false},
		{`{"validation_until":1796083201}`, true, false},
		{`{"validation_until":"invalid"}`, true, false},
		{`{"validation_until":"2026-11-30T23:59:59Z"}`, false, false},
		{`{"validation_until":"2026-12-01T00:00:00Z"}`, false, false},
		{`{"validation_until":"2026-12-01T00:00:00.5Z"}`, false, false},
		{`{"validation_until":"2026-12-01T00:00:01Z"}`, false, true},
	} {
		var claims identityClaims
		err := json.Unmarshal([]byte(tc.value), &claims)
		if (err != nil) != tc.invalid {
			t.Fatalf("deadline %s: %v", tc.value, err)
		}
		if err != nil {
			continue
		}
		if claims.liveValidation(now) {
			t.Fatal("missing role received a validation exception")
		}
		claims.Role = "developer"
		if claims.liveValidation(now) != tc.live {
			t.Fatalf("unexpected access for %s", tc.value)
		}
	}
}

func TestValidationPagePublishesClosedIdentityAndLogoutContract(t *testing.T) {
	t.Parallel()
	var rendered bytes.Buffer
	if err := validationPage.Execute(&rendered, struct {
		Username string
		Email    string
		Role     string
		Release  string
	}{"shauth-validator", "shauth-validator@example.test", "developer", "0123456789ab"}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`data-testid="validation-username">shauth-validator</dd>`,
		`data-testid="validation-email">shauth-validator@example.test</dd>`,
		`data-testid="validation-role">developer</dd>`,
		`data-testid="validation-release"><code>0123456789ab</code></dd>`,
		`method="post" action="/auth/logout"`,
		`>Sign out</button>`,
	} {
		if !strings.Contains(rendered.String(), expected) {
			t.Fatalf("validation page omitted %q", expected)
		}
	}
}

func TestAnonymousValidationReturnsToAppLocalSignedOutPage(t *testing.T) {
	t.Parallel()
	server := &Server{}
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/auth/validation", nil)
	response := httptest.NewRecorder()
	server.validation(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/auth/signed-out" {
		t.Fatalf("anonymous validation response = %d %q", response.Code, response.Header().Get("Location"))
	}
}

func TestRevokedApplicationCookieReturnsToAppLocalSignedOutPage(t *testing.T) {
	t.Parallel()
	server := &Server{config: Config{InsecureCookie: true}}
	request := httptest.NewRequest(http.MethodGet, "http://app.example.test/", nil)
	request.AddCookie(&http.Cookie{Name: server.sessionCookieName(), Value: "invalid-session"})
	response := httptest.NewRecorder()
	server.requireSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("revoked application cookie reached the protected upstream")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/auth/signed-out" {
		t.Fatalf("revoked application cookie response = %d %q", response.Code, response.Header().Get("Location"))
	}
	if values := response.Header().Values("Set-Cookie"); len(values) != 1 || !strings.Contains(values[0], "Max-Age=0") {
		t.Fatalf("revoked application cookie was not cleared: %q", values)
	}
}

func TestGatewaySecurityHeadersDoNotOverrideUpstreamFramingPolicy(t *testing.T) {
	t.Parallel()
	upstream := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
		response.Header().Set("X-Frame-Options", "SAMEORIGIN")
		response.Header().Set("Referrer-Policy", "strict-origin")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := url.Parse("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstreamURL)
	server := &Server{config: Config{Issuer: issuer}}
	request := httptest.NewRequest(http.MethodGet, "https://console.example.test/terminal/", nil)
	response := httptest.NewRecorder()
	server.securityHeaders(proxy).ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	want := map[string]string{
		"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
		"X-Frame-Options":         "SAMEORIGIN",
		"Referrer-Policy":         "strict-origin",
		"X-Content-Type-Options":  "nosniff",
	}
	for name, expected := range want {
		if actual := response.Header().Get(name); actual != expected {
			t.Errorf("%s = %q, want upstream value %q", name, actual, expected)
		}
	}
}

func TestGatewayAuthHandlersRetainGatewaySecurityPolicy(t *testing.T) {
	t.Parallel()
	issuer, err := url.Parse("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: Config{Issuer: issuer}}
	request := httptest.NewRequest(http.MethodGet, "https://console.example.test/auth/healthz", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)

	// No session store is configured here, and health answers for what it
	// can actually prove rather than for what it hopes.
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	wantCSP := "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://auth.example.test"
	if actual := response.Header().Get("Content-Security-Policy"); actual != wantCSP {
		t.Fatalf("Content-Security-Policy = %q, want %q", actual, wantCSP)
	}
	if actual := response.Header().Get("X-Frame-Options"); actual != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", actual)
	}
}

func TestSignedOutPageOffersSameOriginLoginAfterReload(t *testing.T) {
	t.Parallel()
	server := &Server{}

	for attempt := 1; attempt <= 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "https://app.example.test/auth/signed-out", nil)
		response := httptest.NewRecorder()
		server.signedOut(response, request)

		if response.Code != http.StatusOK {
			t.Fatalf("attempt %d: status = %d, want %d", attempt, response.Code, http.StatusOK)
		}
		if actual := response.Header().Get("Content-Type"); actual != "text/html; charset=utf-8" {
			t.Fatalf("attempt %d: Content-Type = %q", attempt, actual)
		}
		if actual := response.Header().Get("Cache-Control"); actual != "no-store" {
			t.Fatalf("attempt %d: Cache-Control = %q, want no-store", attempt, actual)
		}
		body := response.Body.String()
		if !strings.Contains(body, `href="/auth/login"`) {
			t.Fatalf("attempt %d: signed-out page did not link to the same-origin login starter", attempt)
		}
		if !strings.Contains(body, ">Sign in with Shauth</a>") {
			t.Fatalf("attempt %d: signed-out page did not expose the explicit Shauth sign-in control", attempt)
		}
	}
}

func TestGatewayStylesSupportKeyboardFocusAndColorSchemes(t *testing.T) {
	t.Parallel()
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/auth/gateway.css", nil)
	response := httptest.NewRecorder()
	gatewayStyles(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	styles := response.Body.String()
	for _, required := range []string{".button:focus-visible", "prefers-color-scheme:dark", "prefers-reduced-motion:no-preference"} {
		if !strings.Contains(styles, required) {
			t.Errorf("gateway stylesheet omitted %q", required)
		}
	}
}

func TestValidLogoutEvent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		events map[string]json.RawMessage
		want   bool
	}{
		{name: "empty object", events: map[string]json.RawMessage{logoutEvent: json.RawMessage(`{}`)}, want: true},
		{name: "nonempty object", events: map[string]json.RawMessage{logoutEvent: json.RawMessage(`{"reason":"administrator"}`)}, want: false},
		{name: "missing event", events: map[string]json.RawMessage{}, want: false},
		{name: "null", events: map[string]json.RawMessage{logoutEvent: json.RawMessage(`null`)}, want: false},
		{name: "string", events: map[string]json.RawMessage{logoutEvent: json.RawMessage(`"logout"`)}, want: false},
		{name: "array", events: map[string]json.RawMessage{logoutEvent: json.RawMessage(`[]`)}, want: false},
		{name: "invalid JSON", events: map[string]json.RawMessage{logoutEvent: json.RawMessage(`{`)}, want: false},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := validLogoutEvent(test.events); got != test.want {
				t.Fatalf("validLogoutEvent() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestBackchannelLogoutRequiresBodyFormParameter(t *testing.T) {
	t.Parallel()
	server := &Server{}
	for name, request := range map[string]*http.Request{
		"query parameter":      httptest.NewRequest(http.MethodPost, "https://app.example.test/auth/backchannel-logout?logout_token=query", strings.NewReader("")),
		"duplicate body value": httptest.NewRequest(http.MethodPost, "https://app.example.test/auth/backchannel-logout", strings.NewReader("logout_token=one&logout_token=two")),
	} {
		t.Run(name, func(t *testing.T) {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			server.backchannelLogout(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("back-channel logout response was cacheable")
			}
		})
	}
}

func TestBackchannelLogoutRejectsInvalidMediaTypePrefix(t *testing.T) {
	t.Parallel()
	server := &Server{}
	request := httptest.NewRequest(http.MethodPost, "https://app.example.test/auth/backchannel-logout", strings.NewReader("logout_token=value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded-malicious")
	response := httptest.NewRecorder()
	server.backchannelLogout(response, request)
	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnsupportedMediaType)
	}
}

func TestEndSessionURLIdentifiesClientWithoutLocalSession(t *testing.T) {
	t.Parallel()
	postLogout, err := url.Parse("https://app.example.test/auth/signed-out")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: Config{ClientID: "app-client", PostLogoutURL: postLogout}, endSessionEndpoint: "https://auth.example.test/oauth2/sessions/logout"}
	target, err := url.Parse(server.endSessionURL("signed.id.token"))
	if err != nil {
		t.Fatal(err)
	}
	if target.Query().Get("client_id") != "app-client" || target.Query().Get("post_logout_redirect_uri") != postLogout.String() || target.Query().Get("id_token_hint") != "signed.id.token" {
		t.Fatalf("logout request omitted registered client coordinates: %s", target)
	}
	// The provider refuses a return address without the ID token hint.
	bare, err := url.Parse(server.endSessionURL(""))
	if err != nil {
		t.Fatal(err)
	}
	if bare.Query().Has("post_logout_redirect_uri") || bare.Query().Has("id_token_hint") {
		t.Fatalf("a logout request without an ID token carried a return address: %s", bare)
	}
}

func TestProviderLogoutBridgeUsesOnlyTheConfiguredIssuer(t *testing.T) {
	t.Parallel()
	issuer, err := url.Parse("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: Config{Issuer: issuer}}
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/auth/shauth/logout/complete?next=https%3A%2F%2Fattacker.example&code=secret", nil)
	response := httptest.NewRecorder()
	server.providerLogoutComplete(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", response.Code)
	}
	if location := response.Header().Get("Location"); location != "https://auth.example.test/oauth/logout/complete" {
		t.Fatalf("bridge location = %q", location)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("provider logout bridge response was cacheable")
	}
}

func TestSessionEncryptionAdditionalDataBindsIdentity(t *testing.T) {
	t.Parallel()
	base := Session{ID: "session", Subject: "subject", ProviderSessionID: "provider-session"}
	want := string(sessionAdditionalData("client", "https://issuer.example", base))
	for name, value := range map[string]string{
		"client":           string(sessionAdditionalData("another-client", "https://issuer.example", base)),
		"issuer":           string(sessionAdditionalData("client", "https://other-issuer.example", base)),
		"session":          string(sessionAdditionalData("client", "https://issuer.example", Session{ID: "another-session", Subject: base.Subject, ProviderSessionID: base.ProviderSessionID})),
		"subject":          string(sessionAdditionalData("client", "https://issuer.example", Session{ID: base.ID, Subject: "another-subject", ProviderSessionID: base.ProviderSessionID})),
		"provider session": string(sessionAdditionalData("client", "https://issuer.example", Session{ID: base.ID, Subject: base.Subject, ProviderSessionID: "another-provider-session"})),
	} {
		if value == want {
			t.Errorf("%s was not bound into encrypted session additional data", name)
		}
	}
}

func TestInvalidFrontchannelLogoutDoesNotClearApplicationCookie(t *testing.T) {
	t.Parallel()
	issuer, err := url.Parse("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: Config{Issuer: issuer}}
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/auth/frontchannel-logout?iss=https%3A%2F%2Fattacker.example&sid=provider-session", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: strings.Repeat("a", 43)})
	response := httptest.NewRecorder()
	server.frontchannelLogout(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if values := response.Header().Values("Set-Cookie"); len(values) != 0 {
		t.Fatalf("invalid logout request changed application cookies: %q", values)
	}
}

func TestGatewayCookiesAreRemovedBeforeProxying(t *testing.T) {
	t.Parallel()
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	request.AddCookie(&http.Cookie{Name: configCookieName(false), Value: "session"})
	request.AddCookie(&http.Cookie{Name: configTransactionCookieName(false), Value: "transaction"})
	request.AddCookie(&http.Cookie{Name: "application-preference", Value: "dark"})
	removeCookie(request, configCookieName(false))
	removeCookie(request, configTransactionCookieName(false))
	if got := request.Header.Get("Cookie"); got != "application-preference=dark" {
		t.Fatalf("proxied Cookie header = %q", got)
	}
}

func TestProxyHeadersUseConfiguredPublicCoordinates(t *testing.T) {
	t.Parallel()
	publicURL, err := url.Parse("https://app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://upstream.internal/", nil)
	request.Header.Set("Authorization", "Bearer attacker")
	request.Header.Set("Forwarded", "for=attacker;host=attacker.example;proto=http")
	request.Header.Set("X-Forwarded-For", "192.0.2.1")
	request.Header.Set("X-Forwarded-Host", "attacker.example")
	request.Header.Set("X-Forwarded-Proto", "http")
	request.Header.Set("X-Forwarded-Role", "admin")
	request.Header.Set("X-Real-IP", "192.0.2.1")
	sanitizeProxyHeaders(request, Config{PublicURL: publicURL})
	for _, name := range []string{"Authorization", "Forwarded", "X-Forwarded-For", "X-Forwarded-Role", "X-Real-IP"} {
		if value := request.Header.Get(name); value != "" {
			t.Errorf("spoofable %s header survived: %q", name, value)
		}
	}
	if request.Header.Get("X-Forwarded-Host") != "app.example.test" || request.Header.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("public forwarding coordinates were not set: %#v", request.Header)
	}
}

// The Simulator Console answers "/" with Last-Modified and no Cache-Control,
// which lets a browser cache it heuristically. The gateway proxied that through
// untouched, so after logout the shell was re-served from cache as 200: the
// revoked-cookie redirect below never ran because no request reached the
// gateway at all. Authenticated bytes must not outlive the session.
func TestProxiedResponsesAreNotCacheable(t *testing.T) {
	t.Parallel()
	for name, header := range map[string]http.Header{
		"console shell": {
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Last-Modified": []string{"Tue, 21 Jul 2026 18:44:44 GMT"},
		},
		"validated asset": {
			"ETag":          []string{`"abc123"`},
			"Cache-Control": []string{"public, max-age=3600"},
			"Expires":       []string{"Wed, 12 Aug 2026 00:00:00 GMT"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			response := &http.Response{StatusCode: http.StatusOK, Header: header.Clone()}
			if err := denyProxiedCaching(response); err != nil {
				t.Fatalf("denyProxiedCaching() = %v, want nil", err)
			}
			if actual := response.Header.Get("Cache-Control"); actual != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", actual)
			}
			for _, validator := range []string{"ETag", "Last-Modified", "Expires"} {
				if actual := response.Header.Get(validator); actual != "" {
					t.Fatalf("%s = %q, want it removed so a cache cannot revalidate the entry", validator, actual)
				}
			}
		})
	}
}

// ReverseProxy strips the headers a client names in Connection after a legacy
// Director has run, so a client could remove the identity the gateway asserts.
// The upstream must receive the asserted identity whatever Connection says.
func TestUpstreamReceivesAssertedIdentityDespiteConnectionHeader(t *testing.T) {
	t.Parallel()
	received := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		received <- request.Header.Clone()
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	publicURL, err := url.Parse("https://app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	proxy := newUpstreamProxy(Config{UpstreamURL: upstreamURL, PublicURL: publicURL})
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	request.Header.Set("Connection", "X-Forwarded-Role, X-Forwarded-User, X-Forwarded-Proto, X-Forwarded-Host")
	request.Header.Set("X-Forwarded-Role", "admin")
	request = request.WithContext(context.WithValue(request.Context(), identityContextKey, Session{Username: "ada", Email: "ada@example.test", Role: "developer", Subject: "subject-1"}))
	proxy.ServeHTTP(httptest.NewRecorder(), request)
	headers := <-received
	for name, want := range map[string]string{
		"X-Forwarded-User": "ada", "X-Forwarded-Role": "developer", "X-Forwarded-Subject": "subject-1",
		"X-Forwarded-Proto": "https", "X-Forwarded-Host": "app.example.test",
	} {
		if got := headers.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestFrontchannelSessionIDIsBoundedBeforeItIsPersisted(t *testing.T) {
	t.Parallel()
	for sid, want := range map[string]bool{
		"6f1c7c0e-3d2b-4b8e-9a51-0c1f2e3d4a5b": true,
		"":                                     false,
		strings.Repeat("a", maxProviderSessionIDLength):   true,
		strings.Repeat("a", maxProviderSessionIDLength+1): false,
		"sid with spaces": false,
		"sid'; DROP":      false,
	} {
		if got := validProviderSessionID(sid); got != want {
			t.Errorf("validProviderSessionID(%q) = %v, want %v", sid, got, want)
		}
	}
}

// Identity headers cannot be smuggled in under an underscore spelling, which
// servers exposing CGI-style variables read as the real header.
func TestProxyStripsUnderscoreSpelledIdentityHeaders(t *testing.T) {
	t.Parallel()
	publicURL, _ := url.Parse("https://app.example.test")
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	request.Header["X_Forwarded_Role"] = []string{"admin"}
	request.Header["X_FORWARDED_USER"] = []string{"someone-else"}
	request.Header["x_real_ip"] = []string{"203.0.113.1"}
	sanitizeProxyHeaders(request, Config{PublicURL: publicURL})
	for name := range request.Header {
		normalized := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		if normalized == "x-forwarded-role" || normalized == "x-forwarded-user" || normalized == "x-real-ip" {
			t.Fatalf("client header %q reached the upstream", name)
		}
	}
}

// Signing out of an application whose own session has already ended still
// ends the Shauth session: Shauth's sign-out is told which application asked,
// so it returns there afterwards.
func TestLogoutWithoutAnApplicationSessionHandsOverToShauth(t *testing.T) {
	t.Parallel()
	issuer, _ := url.Parse("https://auth.example.test")
	publicURL, _ := url.Parse("https://app.example.test")
	server := &Server{config: Config{Issuer: issuer, PublicURL: publicURL, ClientID: "app-client"}, now: time.Now}
	request := httptest.NewRequest(http.MethodPost, "https://app.example.test/auth/logout", nil)
	request.Header.Set("Origin", "https://app.example.test")
	response := httptest.NewRecorder()
	server.logout(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "https://auth.example.test/logout?client_id=app-client" {
		t.Fatalf("logout without a session = %d %q", response.Code, response.Header().Get("Location"))
	}
}
