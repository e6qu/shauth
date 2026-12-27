// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"strings"
	"testing"
)

func TestNativeOAuthClientRequiresLoopbackCallbackAndProtectedAudience(t *testing.T) {
	client := NativeOAuthClient{
		ID: "native-cli", Name: "Native CLI",
		RedirectURI: "http://127.0.0.1:17652/oauth/callback",
		Audience:    "https://app.example.test", Scopes: []string{"boards"},
		IntrospectionSecret: strings.Repeat("x", 48),
	}
	if err := client.Validate(false); err != nil {
		t.Fatalf("valid native client: %v", err)
	}
	for name, change := range map[string]func(*NativeOAuthClient){
		"remote callback": func(value *NativeOAuthClient) {
			value.RedirectURI = "http://app.example.test:17652/oauth/callback"
		},
		"missing callback port": func(value *NativeOAuthClient) {
			value.RedirectURI = "http://127.0.0.1/oauth/callback"
		},
		"plaintext audience": func(value *NativeOAuthClient) {
			value.Audience = "http://app.example.test"
		},
		"audience path": func(value *NativeOAuthClient) {
			value.Audience = "https://app.example.test/boards"
		},
		"weak introspection secret": func(value *NativeOAuthClient) {
			value.IntrospectionSecret = "short"
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := client
			change(&changed)
			if err := changed.Validate(false); err == nil {
				t.Fatal("invalid native client was accepted")
			}
		})
	}
}

func TestEndpointRegistration(t *testing.T) {
	client := NativeOAuthClient{ID: "native-agent", Name: "Native agent", Audience: "https://app.example.test", ResourcePath: "/api/v1/tools",
		RedirectURI: "http://127.0.0.1:17653/callback", AdditionalRedirectURIs: []string{"http://localhost:17654/callback"},
		Scopes: []string{"tools"}, IntrospectionSecret: strings.Repeat("x", 48)}
	if err := client.Validate(false); err != nil {
		t.Fatal(err)
	}
	if client.Resource() != "https://app.example.test/api/v1/tools" {
		t.Fatal("unexpected resource")
	}
	for _, path := range []string{"tools", "//other", "/a/../tools", "/a%2ftools", "/./tools", "/tools?x", "/tools#x", "/tools/"} {
		other := client
		other.ResourcePath = path
		if other.Validate(false) == nil {
			t.Errorf("accepted resource path %s", path)
		}
	}
	for _, uri := range []string{client.RedirectURI, "http://localhost.example.com:17654/callback", "http://127.0.0.1:17654/*"} {
		other := client
		other.AdditionalRedirectURIs = []string{uri}
		if other.Validate(false) == nil {
			t.Errorf("accepted callback %s", uri)
		}
	}
}
