//go:build acceptance

// SPDX-License-Identifier: AGPL-3.0-or-later
package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/e6qu/shauth/internal/identity"
)

func TestAccessRequestBoundaries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	pool, router := newAcceptanceServer(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) { t.Helper(); _, err := pool.Exec(ctx, sql, args...); must(err) }
	exec("CREATE TABLE users (LIKE public.users INCLUDING ALL); CREATE TABLE app_access_requests (LIKE public.app_access_requests INCLUDING ALL);CREATE TABLE sessions (LIKE public.sessions INCLUDING ALL);CREATE TABLE session_policy AS TABLE public.session_policy")
	s, err := identity.NewStore(pool)
	must(err)
	person := func(id int64, role identity.Role) identity.User {
		t.Helper()
		u, _, err := s.FindOrCreateGitHubUser(ctx, id, fmt.Sprintf("gh%d", id), fmt.Sprintf("gh%d@example.test", id), role)
		must(err)
		return u
	}
	visitor := person(101, identity.RoleApplicant)
	admin := person(102, identity.RoleAdmin)
	dev := person(103, identity.RoleDeveloper)
	outsider := person(104, identity.RoleApplicant)
	if _, _, err = s.FindOrCreateGitHubUser(ctx, 105, "unverified", "", identity.RoleApplicant); err == nil {
		t.Fatal("missing email allowed")
	}
	if _, _, err = s.FindOrCreateGitHubUser(ctx, 0, "unknown", "gh106@example.test", identity.RoleApplicant); err == nil {
		t.Fatal("missing ID allowed")
	}
	apps := []string{}
	for i := 0; i < 12; i++ {
		apps = append(apps, insertAcceptanceCatalogApp(t, pool, fmt.Sprintf("access-%d", i), "https://access.example.test/health"))
	}
	may := func(u identity.User, client string, want bool) {
		t.Helper()
		allowed, err := s.MayUseClient(ctx, u, client)
		must(err)
		if allowed != want {
			t.Fatalf("user %s client %s want %t", u.Username, client, want)
		}
	}
	get := func(raw, path string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "https://auth.example.test"+path, nil)
		if raw != "" {
			r.AddCookie(&http.Cookie{Name: protectedCookieName(browserSessionCookie, true), Value: raw})
		}
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
	}
	raw, _, err := s.CreateSession(ctx, visitor.ID, "test", net.IPv4(127, 0, 0, 1), time.Now())
	must(err)
	get("", "/api/v1/access", 401)
	get("", "/access", 303)
	get(raw, "/api/v1/access", 200)
	get(raw, "/api/v1/admin/access", 403)
	restricted := s.WithAdminOnlyClients([]string{"access-0", "restricted-native"})
	assertAccess := func(u identity.User, client string, want bool) {
		t.Helper()
		got, err := restricted.MayUseClient(ctx, u, client)
		must(err)
		if got != want {
			t.Fatalf("admin-only access for %s to %s: got %v", u.Username, client, got)
		}
	}
	for _, client := range []string{"access-0", "restricted-native"} {
		assertAccess(dev, client, false)
		assertAccess(admin, client, true)
		assertAccess(visitor, client, false)
	}
	assertAccess(dev, "access-1", true)
	for _, u := range []identity.User{visitor, dev} {
		if _, err = restricted.RequestAccess(ctx, u.ID, apps[0]); !errors.Is(err, identity.ErrAccessState) {
			t.Fatal("request for restricted client", err)
		}
	}
	runID := acceptanceUUID(t)
	exec(`INSERT INTO app_validation_runs(id,managed_app_id,app_slug,app_name,oidc_client_id,launch_url,validation_url,signed_out_url,direction,release_revision,validation_contract_hash,status,requested_at,started_at,lease_expires_at)
 SELECT $1,id,slug,name,oidc_client_id,launch_url,validation_url,signed_out_url,'from_app',release_revision,oidc_contract_hash,'running',now(),now(),now()+interval '1 minute' FROM managed_apps WHERE id=$2`, runID, apps[1])
	validators, err := s.EnsureValidationUsers(ctx, "validator", "validator@example.test")
	must(err)
	exec("UPDATE users SET validation_run_id=$1 WHERE id=$2", runID, validators[0].ID)
	assertAccess(validators[0], "access-0", true)
	exec("UPDATE app_validation_runs SET lease_expires_at=now() WHERE id=$1", runID)
	assertAccess(validators[0], "access-0", false)
	may(visitor, "access-0", false)
	may(dev, "access-0", true)
	may(admin, "access-0", true)

	req, err := s.RequestAccess(ctx, visitor.ID, apps[0])
	must(err)
	for _, tc := range []struct {
		db                *identity.Store
		viewer            identity.User
		review, adminOnly bool
	}{{s, visitor, false, false}, {restricted, admin, true, true}} {
		rows, err := tc.db.AccessRequests(ctx, tc.viewer.ID, tc.review)
		must(err)
		if len(rows) != 1 || rows[0].ID != req || rows[0].UserID != visitor.ID || rows[0].AppID != apps[0] || rows[0].Status != "pending" || rows[0].AdminOnly != tc.adminOnly {
			t.Fatalf("incorrect request list for reviewer=%t", tc.review)
		}
	}
	get(raw, "/api/v1/access", 200)
	may(visitor, "access-0", false)
	for _, id := range []string{visitor.ID, dev.ID, outsider.ID} {
		if _, err = s.DecideAccess(ctx, id, req, "approved"); !errors.Is(err, identity.ErrAccessState) {
			t.Fatal("wrong reviewer", err)
		}
	}
	if _, err = restricted.DecideAccess(ctx, admin.ID, req, "approved"); !errors.Is(err, identity.ErrAccessState) {
		t.Fatal("approved restricted client", err)
	}
	_, err = s.DecideAccess(ctx, admin.ID, req, "approved")
	must(err)
	assertAccess(visitor, "access-0", false)
	if _, err = s.DecideAccess(ctx, admin.ID, req, "denied"); !errors.Is(err, identity.ErrAccessState) {
		t.Fatal("decision overwritten", err)
	}
	scoped, err := s.Applicant(ctx, 101)
	must(err)
	if !scoped {
		t.Fatal("returning applicant not found")
	}
	visitor = person(101, identity.RoleApplicant)
	may(visitor, "access-0", true)
	may(visitor, "access-1", false)
	may(outsider, "access-0", false)
	list, err := s.AccessRequests(ctx, outsider.ID, false)
	must(err)
	if len(list) != 0 {
		t.Fatal("request leaked")
	}
	exec("UPDATE managed_apps SET oidc_client_id='replacement' WHERE id=$1", apps[0])
	may(visitor, "access-0", false)
	may(visitor, "replacement", false)
	exec("UPDATE managed_apps SET oidc_client_id='access-0' WHERE id=$1", apps[0])
	_, err = s.DecideAccess(ctx, admin.ID, req, "revoked")
	must(err)
	may(visitor, "access-0", false)
	req, err = s.RequestAccess(ctx, visitor.ID, apps[1])
	must(err)
	_, err = s.DecideAccess(ctx, admin.ID, req, "denied")
	must(err)
	may(visitor, "access-1", false)
	if _, err = s.RequestAccess(ctx, visitor.ID, apps[1]); !errors.Is(err, identity.ErrAccessRate) {
		t.Fatal("24h", err)
	}

	req, err = s.RequestAccess(ctx, visitor.ID, apps[2])
	must(err)
	exec("UPDATE users SET disabled_at=now() WHERE id=$1", visitor.ID)
	if _, _, err = s.FindOrCreateGitHubUser(ctx, 101, "gh101", "gh101@example.test", identity.RoleApplicant); !errors.Is(err, identity.ErrUserInactive) {
		t.Fatal("disabled", err)
	}
	if _, err = s.DecideAccess(ctx, admin.ID, req, "approved"); !errors.Is(err, identity.ErrAccessState) {
		t.Fatal("disabled approval", err)
	}
	get(raw, "/api/v1/access", 401)
	for i := 0; i < 10; i++ {
		_, err = s.RequestAccess(ctx, outsider.ID, apps[i])
		must(err)
		exec("UPDATE app_access_requests SET requested_at=now()-interval '2 hours' WHERE user_id=$1", outsider.ID)
	}
	if _, err = s.RequestAccess(ctx, outsider.ID, apps[10]); !errors.Is(err, identity.ErrAccessRate) {
		t.Fatal("pending limit", err)
	}

}
