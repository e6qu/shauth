// SPDX-License-Identifier: AGPL-3.0-or-later
//go:build acceptance

package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestGatewayHealthFollowsItsSessionStore covers what Shauth's catalog reads
// to decide an application is up. A gateway that cannot reach its session
// store cannot admit or refuse a single request, so it must not report ready.
func TestGatewayHealthFollowsItsSessionStore(t *testing.T) {
	databaseURL := os.Getenv("SHAUTH_ACCEPTANCE_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("SHAUTH_ACCEPTANCE_DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect PostgreSQL: %v", err)
	}
	// Closed explicitly below to make the store unreachable; this is the
	// safety net for an earlier failure.
	t.Cleanup(pool.Close)
	issuer, err := url.Parse("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(pool, "health-acceptance", issuer.String(), "health-acceptance-cookie-secret", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: Config{Issuer: issuer}, store: store}

	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://console.example.test/auth/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("health with a reachable session store = %d, want %d", response.Code, http.StatusOK)
	}
	if body := strings.TrimSpace(response.Body.String()); body != "ok" {
		t.Fatalf("health body = %q, want %q", body, "ok")
	}

	pool.Close()

	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://console.example.test/auth/healthz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("health with an unreachable session store = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if body := response.Body.String(); strings.Contains(body, databaseURL) {
		t.Fatal("the health response repeated the database connection string")
	}
}

// A session store outage must not sign anyone out: the cookie may be valid,
// so the request is refused and the cookie kept. Only a cookie that names no
// live session sends the browser to the signed-out page.
func TestGatewayKeepsSessionsThroughAStoreOutage(t *testing.T) {
	databaseURL := os.Getenv("SHAUTH_ACCEPTANCE_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("SHAUTH_ACCEPTANCE_DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := func() error {
		pool, err := pgxpool.New(ctx, databaseURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		return Migrate(ctx, pool)
	}(); err != nil {
		t.Fatalf("migrate gateway schema: %v", err)
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)
	issuer, _ := url.Parse("https://auth.example.test")
	store, err := NewStore(pool, "outage-acceptance", issuer.String(), "outage-acceptance-cookie-secret", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: Config{Issuer: issuer, ClientID: "outage-acceptance", InsecureCookie: true}, store: store, now: time.Now, proxy: nil}
	protected := server.requireSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("a request reached the application without a session")
	}))
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://console.example.test/", nil)
		r.AddCookie(&http.Cookie{Name: server.sessionCookieName(), Value: strings.Repeat("A", 43)})
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, r)
		return response
	}

	unknown := request()
	if unknown.Code != http.StatusFound || unknown.Header().Get("Location") != "/auth/signed-out" {
		t.Fatalf("a cookie naming no session = %d %q, want the signed-out page", unknown.Code, unknown.Header().Get("Location"))
	}

	pool.Close()
	outage := request()
	if outage.Code != http.StatusServiceUnavailable {
		t.Fatalf("during a store outage = %d, want 503", outage.Code)
	}
	if cookies := outage.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("a store outage cleared the session cookie: %q", cookies)
	}
}

func TestRestrictedGatewayRechecksExistingSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, os.Getenv("SHAUTH_ACCEPTANCE_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	issuer, err := url.Parse("https://auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	client, err := randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(pool, client, issuer.String(), "admin-access-acceptance", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(ctx, "DELETE FROM oidc_gateway_sessions WHERE client_id=$1", client); err != nil {
			t.Error(err)
		}
	}()
	now := time.Now()
	server := &Server{store: store, config: Config{ClientID: client, Issuer: issuer, AdminOnly: true}, now: func() time.Time { return now }}
	for _, tc := range []struct {
		role                string
		validation, allowed bool
	}{{"admin", false, true}, {"developer", false, false}, {"developer", true, true}} {
		id, err := randomUUID()
		if err != nil {
			t.Fatal(err)
		}
		token, err := randomBytes(32)
		if err != nil {
			t.Fatal(err)
		}
		current := Session{ID: id, Subject: id, ProviderSessionID: id, Username: "access", Email: "access@example.test", Role: tc.role, Validation: tc.validation, ExpiresAt: now.Add(time.Minute)}
		if err := store.Create(ctx, current, token, now); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
		r.AddCookie(&http.Cookie{Name: server.sessionCookieName(), Value: base64.RawURLEncoding.EncodeToString(token)})
		if _, _, err := server.currentSession(r); tc.allowed && err != nil || !tc.allowed && !errors.Is(err, errNoSession) {
			t.Fatalf("session for %v: %v", tc, err)
		}
		now = now.Add(2 * time.Minute)
		if _, _, err := server.currentSession(r); !errors.Is(err, errNoSession) {
			t.Fatal("expired session accepted", err)
		}
	}
}
