// SPDX-License-Identifier: AGPL-3.0-or-later

package app

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/e6qu/shauth/internal/config"
	"github.com/e6qu/shauth/internal/identity"
	"github.com/e6qu/shauth/internal/observe"
)

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

func (s *Server) nativeClient(id string) (config.NativeOAuthClient, bool) {
	for _, client := range s.config.NativeOAuthClients {
		if client.ID == id {
			return client, true
		}
	}
	return config.NativeOAuthClient{}, false
}

type nativeRegistration struct {
	ID                string   `json:"client_id"`
	Name              string   `json:"client_name"`
	RedirectURIs      []string `json:"redirect_uris"`
	ResponseTypes     []string `json:"response_types"`
	GrantTypes        []string `json:"grant_types"`
	TokenEndpointAuth string   `json:"token_endpoint_auth_method"`
	Scope             string   `json:"scope"`
	Audience          []string `json:"audience"`
	SubjectType       string   `json:"subject_type"`
}

func (s *Server) bootstrapNativeClients(ctx context.Context) error {
	for _, client := range s.config.NativeOAuthClients {
		err := s.store.WithOIDCClientLock(ctx, client.ID, func(ctx context.Context) error {
			return s.store.WithSessionPolicyLock(ctx, func(ctx context.Context) error {
				return s.registerNativeClient(ctx, client)
			})
		})
		if err != nil {
			return fmt.Errorf("register native OAuth client %q: %w", client.ID, err)
		}
	}
	return nil
}

func (s *Server) registerNativeClient(ctx context.Context, client config.NativeOAuthClient) error {
	want := nativeRegistration{
		ID: client.ID, Name: client.Name, RedirectURIs: append([]string{client.RedirectURI}, client.AdditionalRedirectURIs...),
		ResponseTypes: []string{"code"}, GrantTypes: []string{"authorization_code", "refresh_token", deviceGrant},
		TokenEndpointAuth: "none", Scope: strings.Join(append([]string{"openid", "offline_access"}, client.Scopes...), " "),
		Audience: []string{client.Resource()}, SubjectType: "public",
	}
	path := "/admin/clients/" + client.ID
	endpoint := s.config.HydraAdminURL.ResolveReference(&url.URL{Path: path})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	response, err := s.doProvider(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
		var existing nativeRegistration
		if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&existing); err != nil {
			return fmt.Errorf("decode public client registration: %w", err)
		}
		if existing.ID != want.ID || existing.Name != want.Name ||
			existing.TokenEndpointAuth != want.TokenEndpointAuth || existing.SubjectType != want.SubjectType ||
			!sameSet(existing.RedirectURIs, want.RedirectURIs) || !sameSet(existing.ResponseTypes, want.ResponseTypes) ||
			!sameSet(existing.GrantTypes, want.GrantTypes) || !sameSet(existing.Audience, want.Audience) ||
			!sameSet(strings.Fields(existing.Scope), strings.Fields(want.Scope)) {
			return fmt.Errorf("the existing public client does not match the deployment configuration")
		}
		return nil
	case http.StatusNotFound:
	default:
		return fmt.Errorf("Hydra client lookup returned HTTP %d", response.StatusCode)
	}
	policy, err := s.store.SessionPolicy(ctx)
	if err != nil {
		return err
	}
	body := map[string]any{
		"client_id": want.ID, "client_name": want.Name, "redirect_uris": want.RedirectURIs,
		"response_types": want.ResponseTypes, "grant_types": want.GrantTypes,
		"token_endpoint_auth_method": want.TokenEndpointAuth, "scope": want.Scope,
		"audience": want.Audience, "subject_type": want.SubjectType,
	}
	for name, lifetime := range hydraClientLifespans(policy) {
		body[name] = lifetime
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	endpoint = s.config.HydraAdminURL.ResolveReference(&url.URL{Path: "/admin/clients"})
	request, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	created, err := s.doProvider(request)
	if err != nil {
		return err
	}
	defer created.Body.Close()
	if created.StatusCode != http.StatusCreated {
		return fmt.Errorf("Hydra public client creation returned HTTP %d", created.StatusCode)
	}
	return nil
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

type introspectedToken struct {
	Active   bool     `json:"active"`
	Issuer   string   `json:"iss"`
	Audience []string `json:"aud"`
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Use      string   `json:"token_use"`
	Expiry   uint64   `json:"exp"`
	ValidAt  uint64   `json:"nbf"`
	Subject  string   `json:"sub"`
}

func (s *Server) nativeIntrospect(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	client, found := s.nativeClient(id)
	if !ok || !found || r.Header.Get("Origin") != "" ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(client.IntrospectionSecret)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="Shauth introspection"`)
		writeAdminAPIError(w, http.StatusUnauthorized, "resource authentication required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		writeAdminAPIError(w, http.StatusBadRequest, "invalid introspection request")
		return
	}
	tokens := r.PostForm["token"]
	if len(tokens) != 1 || tokens[0] == "" || len(tokens[0]) > 16<<10 ||
		strings.ContainsAny(tokens[0], " \r\n\t") {
		writeAdminAPIError(w, http.StatusBadRequest, "invalid access token")
		return
	}
	inactive := func() { writeAdminAPIJSON(w, http.StatusOK, map[string]bool{"active": false}) }
	form := url.Values{"token": tokens, "token_type_hint": {"access_token"}}
	endpoint := s.config.HydraAdminURL.ResolveReference(&url.URL{Path: "/admin/oauth2/introspect"})
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		writeAdminAPIError(w, http.StatusServiceUnavailable, "OAuth provider is unavailable")
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := s.doProvider(request)
	if err != nil {
		writeAdminAPIError(w, http.StatusServiceUnavailable, "OAuth provider is unavailable")
		return
	}
	defer response.Body.Close()
	var result struct {
		introspectedToken
		Extra struct {
			SID string `json:"sid"`
		} `json:"ext"`
	}
	if response.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result) != nil {
		writeAdminAPIError(w, http.StatusServiceUnavailable, "OAuth provider returned invalid token metadata")
		return
	}
	if !result.Active || result.Issuer != s.config.PublicURL.String() ||
		result.ClientID != client.ID || !slices.Equal(result.Audience, []string{client.Resource()}) ||
		result.Use != "access_token" || !uuidPathPattern.MatchString(result.Subject) || result.Extra.SID == "" {
		inactive()
		return
	}
	owner, active, err := s.store.ProviderSessionAccount(r.Context(), result.Extra.SID)
	if err != nil && !errors.Is(err, identity.ErrSessionNotFound) {
		observe.Errorf("native OAuth introspection could not read the sign-in session: %v", err)
		writeAdminAPIError(w, http.StatusServiceUnavailable, "OAuth session state is unavailable")
		return
	}
	if err != nil || !active || owner != result.Subject {
		inactive()
		return
	}
	if s.store.AdminOnly(client.ID) {
		user, err := s.store.UserByID(r.Context(), owner)
		if err != nil {
			writeAdminAPIError(w, http.StatusServiceUnavailable, "account state is unavailable")
			return
		}
		allowed, err := s.store.MayUseClient(r.Context(), user, client.ID)
		if err != nil {
			writeAdminAPIError(w, http.StatusServiceUnavailable, "application policy is unavailable")
			return
		}
		if !allowed {
			inactive()
			return
		}
	}
	writeAdminAPIJSON(w, http.StatusOK, result.introspectedToken)
}

func (s *Server) providerToken(w http.ResponseWriter, r *http.Request) {
	// Preserve the original token form for Hydra, including extension parameters.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeAdminAPIError(w, http.StatusBadRequest, "invalid token request")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !s.bindResource(w, r, false) {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	s.hydraPublic.ServeHTTP(w, r)
}

// RFC 8707 clients identify a protected endpoint with resource. Hydra's
// consent flow uses audience. Only translate a registered, exact resource.
func (s *Server) bindResource(w http.ResponseWriter, r *http.Request, authorize bool) bool {
	if len(s.config.NativeOAuthClients) == 0 {
		return true
	}
	if err := r.ParseForm(); err != nil {
		writeAdminAPIError(w, http.StatusBadRequest, "invalid OAuth parameters")
		return false
	}
	if !r.Form.Has("resource") {
		return true
	}
	client, ok := s.nativeClient(r.Form.Get("client_id"))
	if !ok || len(r.Form["client_id"]) != 1 || !matchesResource(client.Resource(), r.Form) {
		noStore(w)
		writeAdminAPIJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target"})
		return false
	}
	if authorize && !r.Form.Has("audience") {
		query := r.URL.Query()
		query.Set("audience", client.Resource())
		r.URL.RawQuery = query.Encode()
	}
	return true
}

func matchesResource(expected string, params url.Values) bool {
	if len(params["audience"]) > 1 || (params.Has("audience") && params.Get("audience") != expected) {
		return false
	}
	for _, resource := range params["resource"] {
		if resource != expected {
			return false
		}
	}
	return len(params["resource"]) > 0
}
