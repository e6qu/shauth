// SPDX-License-Identifier: AGPL-3.0-or-later

package app

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const deviceAccept = "/admin/oauth2/auth/requests/device/accept"

var deviceUserCode = regexp.MustCompile(`^[a-zA-Z0-9-]{4,32}$`)

func (s *Server) deviceAuthorization(w http.ResponseWriter, r *http.Request) {
	if len(s.config.NativeOAuthClients) == 0 {
		s.notFound(w, r)
		return
	}
	challenge := r.URL.Query().Get("device_challenge")
	if challenge == "" || len(challenge) > 8192 {
		s.failPage(w, r, http.StatusBadRequest, "Start device sign-in from your application to get a new code.")
		return
	}
	code := r.URL.Query().Get("user_code")
	if !deviceUserCode.MatchString(code) {
		code = ""
	}
	s.render(w, r, "device-authorization", s.view(r, "Verify device code", map[string]any{
		"Challenge": challenge,
		"UserCode":  code,
	}))
}

func (s *Server) deviceAuthorizationPost(w http.ResponseWriter, r *http.Request) {
	if len(s.config.NativeOAuthClients) == 0 {
		s.notFound(w, r)
		return
	}
	challenge := r.PostForm.Get("device_challenge")
	code := strings.TrimSpace(r.PostForm.Get("user_code"))
	if challenge == "" || len(challenge) > 8192 || !deviceUserCode.MatchString(code) {
		s.failPage(w, r, http.StatusBadRequest, "Enter the code shown by your application.")
		return
	}
	redirect, err := s.hydraAccept(r.Context(), deviceAccept, challenge, map[string]string{"user_code": code})
	if err != nil {
		s.failPage(w, r, http.StatusBadRequest, "The device code could not be verified. Check the code or start again from the application.")
		return
	}
	destination, err := url.Parse(redirect)
	if err != nil || destination.User != nil || destination.Fragment != "" ||
		destination.Scheme != s.config.PublicURL.Scheme || destination.Host != s.config.PublicURL.Host ||
		destination.Path != "/oauth2/device/verify" || destination.Query().Get("device_verifier") == "" {
		s.failPage(w, r, http.StatusBadGateway, "The authorization provider returned an invalid device response.")
		return
	}
	if _, ok := s.nativeClient(destination.Query().Get("client_id")); !ok {
		s.failPage(w, r, http.StatusForbidden, "This application is not enabled for device sign-in.")
		return
	}
	http.Redirect(w, r, destination.String(), http.StatusSeeOther)
}

func (s *Server) deviceAuthorizationDone(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "device-authorization-done", s.view(r, "Return to your application", nil))
}
