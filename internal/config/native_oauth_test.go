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
