// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// NativeOAuthClient describes a public OAuth client and its protected resource.
// The introspection secret authenticates the resource server and is never part
// of the public application's registration.
type NativeOAuthClient struct {
	ID                     string   `json:"client_id"`
	Name                   string   `json:"name"`
	RedirectURI            string   `json:"redirect_uri"`
	AdditionalRedirectURIs []string `json:"additional_redirect_uris,omitempty"`
	ResourcePath           string   `json:"resource_path,omitempty"`
	Audience               string   `json:"audience"`
	Scopes                 []string `json:"scopes"`
	IntrospectionSecret    string   `json:"introspection_secret"`
}

var nativeClientID = regexp.MustCompile(`^[a-z][a-z0-9-]{2,127}$`)
var resourceSegment = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
var nativeScope = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Resource returns the exact token audience, including any endpoint path.
func (c NativeOAuthClient) Resource() string { return c.Audience + c.ResourcePath }

func (c NativeOAuthClient) Validate(allowInsecure bool) error {
	if !nativeClientID.MatchString(c.ID) || strings.TrimSpace(c.Name) == "" || len(c.Name) > 160 {
		return fmt.Errorf("a native OAuth client requires a valid identifier and name")
	}
	if len(c.AdditionalRedirectURIs) > 15 {
		return fmt.Errorf("too many native OAuth callbacks")
	}
	callbacks := map[string]bool{}
	for _, raw := range append([]string{c.RedirectURI}, c.AdditionalRedirectURIs...) {
		if callbacks[raw] {
			return fmt.Errorf("duplicate native OAuth callback")
		}
		callbacks[raw] = true
		redirect, err := url.Parse(raw)
		if err != nil || redirect.Scheme != "http" || redirect.User != nil ||
			redirect.Path == "" || redirect.Path == "/" || redirect.RawQuery != "" ||
			redirect.ForceQuery || strings.Contains(raw, "#") || strings.ContainsAny(raw, "*") {
			return fmt.Errorf("native OAuth redirect must be an HTTP loopback callback URL")
		}
		ip := net.ParseIP(redirect.Hostname())
		port, portErr := strconv.ParseUint(redirect.Port(), 10, 16)
		if (redirect.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) || portErr != nil || port == 0 {
			return fmt.Errorf("native OAuth redirect must use a loopback host and an explicit port")
		}
	}
	audience, err := url.Parse(c.Audience)
	if err != nil || audience.User != nil || audience.Hostname() == "" || audience.Path != "" ||
		audience.RawQuery != "" || audience.ForceQuery || audience.Fragment != "" ||
		(audience.Scheme != "https" && !(allowInsecure && audience.Scheme == "http" && loopbackHost(audience.Hostname()))) {
		return fmt.Errorf("native OAuth audience must be an HTTPS resource origin")
	}
	if c.ResourcePath != "" {
		if !strings.HasPrefix(c.ResourcePath, "/") || len(c.ResourcePath) > 1024 {
			return fmt.Errorf("invalid native OAuth resource path")
		}
		for _, part := range strings.Split(c.ResourcePath[1:], "/") {
			if part == "." || part == ".." || !resourceSegment.MatchString(part) {
				return fmt.Errorf("invalid native OAuth resource path segment")
			}
		}
	}
	if len(c.Scopes) == 0 || len(c.Scopes) > 16 {
		return fmt.Errorf("native OAuth client requires one or more resource scopes")
	}
	seen := map[string]bool{"openid": true, "offline_access": true, "offline": true}
	for _, scope := range c.Scopes {
		if !nativeScope.MatchString(scope) || seen[scope] {
			return fmt.Errorf("native OAuth client has an invalid or duplicate resource scope")
		}
		seen[scope] = true
	}
	if len(c.IntrospectionSecret) < 32 || strings.ContainsAny(c.IntrospectionSecret, "\r\n\x00") {
		return fmt.Errorf("native OAuth introspection requires a distinct secret of at least 32 characters")
	}
	return nil
}
