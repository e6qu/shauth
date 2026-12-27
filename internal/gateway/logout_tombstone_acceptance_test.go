// SPDX-License-Identifier: AGPL-3.0-or-later
//go:build acceptance

package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPausedCallbackCannotCreateSessionAfterProviderLogout(t *testing.T) {
	databaseURL := os.Getenv("SHAUTH_ACCEPTANCE_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("SHAUTH_ACCEPTANCE_DATABASE_URL is required")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect PostgreSQL: %v", err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate gateway schema: %v", err)
	}

	for _, test := range []struct {
		name   string
		revoke func(*Store, string, time.Time) error
	}{
		{
			name: "front-channel",
			revoke: func(store *Store, sid string, now time.Time) error {
				return store.RevokeFrontchannelSession(ctx, sid, now)
			},
		},
		{
			name: "back-channel",
			revoke: func(store *Store, sid string, now time.Time) error {
				return store.RevokeProviderSession(ctx, sid, "logout-token-"+sid, now.Add(time.Minute), now)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now().UTC()
			sessionID := randomGatewayUUID()
			providerSID := "provider-" + strings.ReplaceAll(sessionID, "-", "")
			clientID := "acceptance-" + strings.ReplaceAll(randomGatewayUUID(), "-", "")
			store, err := NewStore(pool, clientID, "https://auth.example.test", strings.Repeat("s", 32), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = pool.Exec(ctx, `DELETE FROM oidc_gateway_sessions WHERE client_id=$1`, clientID)
				_, _ = pool.Exec(ctx, `DELETE FROM oidc_gateway_logout_tokens WHERE client_id=$1`, clientID)
				_, _ = pool.Exec(ctx, `DELETE FROM oidc_gateway_logout_tombstones WHERE client_id=$1`, clientID)
			}()

			// The relying-party callback has verified its provider response but is
			// paused before persistence. Logout must win durably even though no
			// local application session exists yet.
			if err := test.revoke(store, providerSID, now); err != nil {
				t.Fatalf("record provider logout: %v", err)
			}
			session := Session{
				ID:                sessionID,
				Subject:           randomGatewayUUID(),
				ProviderSessionID: providerSID,
				IDToken:           "verified-id-token",
				Username:          "acceptance-user",
				Email:             "acceptance@example.test",
				Role:              "developer",
				ExpiresAt:         now.Add(time.Hour),
			}
			if err := store.Create(ctx, session, []byte("paused-callback-token"), now.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "logged out") {
				t.Fatalf("paused callback was not rejected after logout: %v", err)
			}
			var sessions int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM oidc_gateway_sessions WHERE client_id=$1 AND provider_session_id=$2`, clientID, providerSID).Scan(&sessions); err != nil {
				t.Fatal(err)
			}
			if sessions != 0 {
				t.Fatalf("logged-out provider session was persisted %d times", sessions)
			}
		})
	}
}

func TestUpstreamLogoutRetriesAfterLocalRevocation(t *testing.T) {
	databaseURL := os.Getenv("SHAUTH_ACCEPTANCE_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("SHAUTH_ACCEPTANCE_DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	sid, jti := randomGatewayUUID(), randomGatewayUUID()
	makeRelyingParty := func() (*Store, []byte) {
		t.Helper()
		id := "acceptance-" + randomGatewayUUID()
		browserToken := []byte(randomGatewayUUID())
		store, err := NewStore(pool, id, "https://auth.example.test", strings.Repeat("s", 32), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := pool.Exec(cleanup, `DELETE FROM oidc_gateway_sessions WHERE client_id=$1`, id); err != nil {
				t.Error(err)
			}
			if _, err := pool.Exec(cleanup, `DELETE FROM oidc_gateway_logout_tokens WHERE client_id=$1`, id); err != nil {
				t.Error(err)
			}
			if _, err := pool.Exec(cleanup, `DELETE FROM oidc_gateway_logout_tombstones WHERE client_id=$1`, id); err != nil {
				t.Error(err)
			}
		})
		if err := store.Create(ctx, Session{
			ID: randomGatewayUUID(), Subject: "acceptance-user", ProviderSessionID: sid,
			Username: "acceptance-user", Email: "acceptance@example.test", Role: "developer",
			ExpiresAt: now.Add(time.Hour),
		}, browserToken, now); err != nil {
			t.Fatal(err)
		}
		return store, browserToken
	}
	// The stores represent separate relying parties and persist real sessions.
	// Keep the pool open until the test's cleanup callbacks have removed them.
	local, localToken := makeRelyingParty()
	upstream, upstreamToken := makeRelyingParty()
	acknowledge := func() error {
		return local.recordProviderLogout(ctx, sid, jti, now.Add(5*time.Minute), now, true)
	}
	if err := acknowledge(); err != nil {
		t.Fatal(err)
	}
	if err := local.deliverProviderLogout(ctx, jti, func(ctx context.Context) error {
		unavailable, cancel := context.WithCancel(ctx)
		cancel()
		return upstream.RevokeFrontchannelSession(unavailable, sid, now)
	}); err == nil {
		t.Fatal("unavailable upstream delivery succeeded")
	}
	if _, err := local.Find(ctx, localToken, now); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("local session survived the failed delivery: %v", err)
	}
	if _, err := upstream.Find(ctx, upstreamToken, now); err != nil {
		t.Fatalf("upstream session disappeared before redelivery: %v", err)
	}
	if err := acknowledge(); err != nil {
		t.Fatalf("retry was refused while delivery was pending: %v", err)
	}
	if err := local.deliverProviderLogout(ctx, jti, func(ctx context.Context) error {
		return upstream.RevokeFrontchannelSession(ctx, sid, now)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := upstream.Find(ctx, upstreamToken, now); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("upstream session survived successful delivery: %v", err)
	}
	if err := acknowledge(); !errors.Is(err, ErrLogoutTokenReplayed) {
		t.Fatalf("completed logout was replayable: %v", err)
	}
}

func randomGatewayUUID() string {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		panic(err)
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16])
}
