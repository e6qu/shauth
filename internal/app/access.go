// SPDX-License-Identifier: AGPL-3.0-or-later

package app

import (
	"errors"
	"net/http"
	"strings"

	"github.com/e6qu/shauth/internal/identity"
	"github.com/e6qu/shauth/internal/observe"
)

type accessChoice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

func (s *Server) accessRequests(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	api := strings.HasPrefix(r.URL.Path, "/api/v1/")
	admin := strings.HasPrefix(r.URL.Path, "/admin/") || strings.HasPrefix(r.URL.Path, "/api/v1/admin/")
	fail := func(status int, message string) {
		if api {
			writeAdminAPIError(w, status, message)
		} else {
			s.failPage(w, r, status, message)
		}
	}
	user, session, err := s.current(r)
	if err != nil {
		if api {
			fail(401, "Sign in to Shauth.")
		} else if admin {
			http.Redirect(w, r, "/login?next=/admin/access", 303)
		} else {
			http.Redirect(w, r, "/oauth/github?next=/access", 303)
		}
		return
	}
	if admin && user.Role != identity.RoleAdmin {
		fail(403, "Only administrators can review access requests.")
		return
	}
	ctx := r.Context()
	if r.Method == http.MethodPost {
		by := browserActor(r, user, session)
		var id, subject, action string
		if admin {
			id = r.PathValue("id")
			action = r.PostForm.Get("decision")
			subject, err = s.store.DecideAccess(ctx, user.ID, id, action)
		} else {
			subject = user.ID
			action = "requested"
			id, err = s.store.RequestAccess(ctx, user.ID, r.PostForm.Get("app_id"))
		}
		switch {
		case errors.Is(err, identity.ErrAccessRate):
			fail(429, "Limit reached. Check pending requests. Wait 24 hours before asking for the same app again.")
			return
		case errors.Is(err, identity.ErrAccessState):
			fail(409, "This request cannot be changed. Refresh the list and check the application.")
			return
		case err != nil:
			observe.Errorf("change application access: %v", err)
			fail(500, "Could not save this decision.")
			return
		}
		s.record(ctx, by, "app_access."+action, subject, map[string]any{"request_id": id})
		if action == "revoked" {
			if _, err = s.revokeUserSessions(ctx, subject, "", by); err != nil {
				observe.Errorf("end sessions after app access revocation: %v", err)
				fail(502, "Grant revoked. Session cleanup failed. End the account's sessions from Users and sessions.")
				return
			}
		}
		if api {
			writeAdminAPIJSON(w, 200, map[string]string{"id": id, "action": action})
			return
		}
		if admin {
			s.redirectWithNotice(w, r, "/admin/access", false, "Request "+action+".")
		} else {
			s.redirectWithNotice(w, r, "/access", false, "Request sent for review.")
		}
		return
	}
	requests, err := s.store.AccessRequests(ctx, user.ID, admin)
	if err != nil {
		observe.Errorf("list access requests: %v", err)
		fail(500, "Could not load access requests.")
		return
	}
	choices := []accessChoice{}
	if !admin {
		apps, err := s.store.ListManagedApps(ctx)
		if err != nil {
			observe.Errorf("list requestable apps: %v", err)
			fail(500, "Could not load the application list.")
			return
		}
		states := map[string]string{}
		for _, row := range requests {
			if states[row.AppID] == "" {
				states[row.AppID] = row.Status
			}
		}
		for _, app := range apps {
			if s.store.AdminOnly(app.OIDCClientID) {
				continue
			}
			choices = append(choices, accessChoice{app.ID, app.Name, states[app.ID]})
		}
	}
	if api {
		writeAdminAPIJSON(w, 200, map[string]any{"requests": requests, "apps": choices})
		return
	}
	s.render(w, r, "access", s.view(r, "Application access", map[string]any{
		"SignedIn": true, "User": newUserRecord(user), "IsAdmin": user.Role == identity.RoleAdmin, "Review": admin,
		"Requests": requests, "Choices": choices, "Done": noticeDone(r), "Scoped": user.Role == identity.RoleApplicant,
	}))
}

func (s *Server) checkClient(w http.ResponseWriter, r *http.Request, user identity.User, client string) bool {
	allowed, err := s.store.MayUseClient(r.Context(), user, client)
	if err != nil {
		observe.Errorf("check application access: %v", err)
		s.failPage(w, r, 500, "Could not check application access.")
		return false
	}
	if !allowed && s.store.AdminOnly(client) {
		s.failPage(w, r, http.StatusForbidden, "Only administrators can open this application.")
		return false
	}
	if !allowed {
		http.Redirect(w, r, "/access", http.StatusSeeOther)
	}
	return allowed
}
