// SPDX-License-Identifier: AGPL-3.0-or-later
//go:build acceptance

package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/e6qu/shauth/internal/identity"
)

func TestAppApprovalIsBoundToTheGitHubAccountAndManagedClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, _ := newAcceptanceServer(t)
	if _, err := pool.Exec(ctx, `CREATE TABLE users (LIKE public.users INCLUDING ALL);
 CREATE TABLE app_access_requests (LIKE public.app_access_requests INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	applicant, _, err := store.FindOrCreateGitHubUser(ctx, 1, "requester", "requester@example.test", identity.RoleApplicant)
	if err != nil {
		t.Fatal(err)
	}
	admin, _, err := store.FindOrCreateGitHubUser(ctx, 2, "reviewer", "reviewer@example.test", identity.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	appID := insertAcceptanceCatalogApp(t, pool, "access-test", "https://access-test.example.test/health")
	check := func(user identity.User, client string, want bool) {
		t.Helper()
		ok, err := store.MayUseClient(ctx, user, client)
		if err != nil || ok != want {
			t.Fatalf("client %s: got %t, %v, want %t", client, ok, err, want)
		}
	}
	check(applicant, "access-test", false)
	id, err := store.RequestAccess(ctx, applicant.ID, appID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RequestAccess(ctx, applicant.ID, appID); !errors.Is(err, identity.ErrAccessRate) {
		t.Fatalf("duplicate request: %v", err)
	}
	if _, err := store.DecideAccess(ctx, applicant.ID, id, "approved"); !errors.Is(err, identity.ErrAccessState) {
		t.Fatalf("self approval: %v", err)
	}
	check(applicant, "access-test", false)
	if _, err := store.DecideAccess(ctx, admin.ID, id, "approved"); err != nil {
		t.Fatal(err)
	}
	check(applicant, "access-test", true)
	check(applicant, "unregistered", false)
	renamed, _, err := store.FindOrCreateGitHubUser(ctx, 1, "changed", "requester@example.test", identity.RoleApplicant)
	if err != nil {
		t.Fatal(err)
	}
	check(renamed, "access-test", true)
	other, _, err := store.FindOrCreateGitHubUser(ctx, 3, "requester", "another@example.test", identity.RoleApplicant)
	if err != nil {
		t.Fatal(err)
	}
	check(other, "access-test", false)
	if _, err := store.DecideAccess(ctx, admin.ID, id, "revoked"); err != nil {
		t.Fatal(err)
	}
	check(renamed, "access-test", false)
	for n := 1; n <= 5; n++ {
		app := insertAcceptanceCatalogApp(t, pool, fmt.Sprintf("access-%d", n), "https://access-test.example.test/health")
		_, err := store.RequestAccess(ctx, applicant.ID, app)
		if n == 5 && !errors.Is(err, identity.ErrAccessRate) || n < 5 && err != nil {
			t.Fatalf("submission %d: %v", n, err)
		}
	}
}
