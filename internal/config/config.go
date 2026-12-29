// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/e6qu/shauth/internal/monitoring"
)

var tenantIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

// Config contains the runtime coordinates required by the Shauth login and
// administration application. Secrets are supplied solely through the runtime
// environment, normally from AWS Secrets Manager.
type Config struct {
	AdminOnlyClients         []string
	Address                  string
	PublicURL                *url.URL
	DatabaseURL              string
	HydraAdminURL            *url.URL
	HydraPublicURL           *url.URL
	GitHubClientID           string
	GitHubClientSecret       string
	GitHubAccountLookupToken string
	GitHubDeveloperTeam      string
	GitHubAdminTeam          string
	EntraTenantID            string
	EntraClientID            string
	EntraClientSecret        string
	BootstrapAdminEmail      string
	BootstrapAdminPassword   string
	ValidationUsername       string
	ValidationEmail          string
	AllowInsecureCookies     bool
	SESRegion                string
	InvitationEmailFrom      string
	BootstrapApps            []BootstrapApp
	NativeOAuthClients       []NativeOAuthClient
	MonitoringSources        []monitoring.Source
	ValidatorToken           string
	ValidationStatusToken    string
	SessionResetToken        string
	AdminAPIReadToken        string
	AdminAPIWriteToken       string
	// TokenHookToken authenticates Ory Hydra's call to the token hook, which
	// re-reads the account behind every token Hydra issues or refreshes.
	TokenHookToken string
}

// BootstrapApp is a confidential OpenID Connect client and its corresponding
// deployed service. Deployment supplies this only through a Secrets Manager
// backed environment variable because it includes the client secret.
type BootstrapApp struct {
	Slug                   string   `json:"slug"`
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	LaunchURL              string   `json:"launch_url"`
	OIDCClientID           string   `json:"oidc_client_id"`
	OIDCClientSecret       string   `json:"oidc_client_secret"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	FrontChannelLogoutURI  string   `json:"frontchannel_logout_uri"`
	BackChannelLogoutURI   string   `json:"backchannel_logout_uri"`
	HealthURL              string   `json:"health_url"`
	MonitoringURL          string   `json:"monitoring_url"`
	// MonitoringToken is the bearer presented when reading MonitoringURL. It
	// travels on this Secrets Manager backed variable because it is a
	// credential, alongside the client secret already carried here, rather than
	// on a new channel of its own.
	MonitoringToken string `json:"monitoring_token"`
	ValidationURL   string `json:"validation_url"`
	SignedOutURL    string `json:"signed_out_url"`
	ReleaseRevision string `json:"release_revision"`
}

// Load reads and validates the complete production configuration.
func Load(getenv func(string) string) (Config, error) {
	publicURL, err := requiredURL(getenv, "SHAUTH_PUBLIC_URL")
	if err != nil {
		return Config{}, err
	}
	hydraAdminURL, err := requiredURL(getenv, "HYDRA_ADMIN_URL")
	if err != nil {
		return Config{}, err
	}
	hydraPublicURL, err := requiredURL(getenv, "HYDRA_PUBLIC_INTERNAL_URL")
	if err != nil {
		return Config{}, err
	}

	config := Config{
		Address:                  getenv("SHAUTH_LISTEN_ADDRESS"),
		PublicURL:                publicURL,
		DatabaseURL:              getenv("DATABASE_URL"),
		HydraAdminURL:            hydraAdminURL,
		HydraPublicURL:           hydraPublicURL,
		GitHubClientID:           getenv("GITHUB_CLIENT_ID"),
		GitHubClientSecret:       getenv("GITHUB_CLIENT_SECRET"),
		GitHubAccountLookupToken: getenv("SHAUTH_GITHUB_ACCOUNT_LOOKUP_TOKEN"),
		GitHubDeveloperTeam:      getenv("GITHUB_DEVELOPER_TEAM"),
		GitHubAdminTeam:          getenv("GITHUB_ADMIN_TEAM"),
		EntraTenantID:            getenv("ENTRA_TENANT_ID"),
		EntraClientID:            getenv("ENTRA_CLIENT_ID"),
		EntraClientSecret:        getenv("ENTRA_CLIENT_SECRET"),
		BootstrapAdminEmail:      getenv("SHAUTH_BOOTSTRAP_ADMIN_EMAIL"),
		BootstrapAdminPassword:   getenv("SHAUTH_BOOTSTRAP_ADMIN_PASSWORD"),
		ValidationUsername:       getenv("SHAUTH_VALIDATION_USERNAME"),
		ValidationEmail:          getenv("SHAUTH_VALIDATION_EMAIL"),
		AllowInsecureCookies:     getenv("SHAUTH_ALLOW_INSECURE_COOKIES") == "true",
		SESRegion:                getenv("SHAUTH_SES_REGION"),
		InvitationEmailFrom:      getenv("SHAUTH_INVITATION_EMAIL_FROM"),
		ValidatorToken:           getenv("SHAUTH_VALIDATOR_TOKEN"),
		ValidationStatusToken:    getenv("SHAUTH_VALIDATION_STATUS_TOKEN"),
		SessionResetToken:        getenv("SHAUTH_SESSION_RESET_TOKEN"),
		AdminAPIReadToken:        getenv("SHAUTH_ADMIN_API_READ_TOKEN"),
		AdminAPIWriteToken:       getenv("SHAUTH_ADMIN_API_WRITE_TOKEN"),
		TokenHookToken:           getenv("SHAUTH_TOKEN_HOOK_TOKEN"),
	}
	if (config.BootstrapAdminEmail == "") != (config.BootstrapAdminPassword == "") {
		return Config{}, fmt.Errorf("SHAUTH_BOOTSTRAP_ADMIN_EMAIL and SHAUTH_BOOTSTRAP_ADMIN_PASSWORD must be set together")
	}
	if config.BootstrapAdminPassword != "" && (len(config.BootstrapAdminPassword) < 14 || len(config.BootstrapAdminPassword) > 72) {
		return Config{}, fmt.Errorf("SHAUTH_BOOTSTRAP_ADMIN_PASSWORD must have 14 to 72 bytes")
	}
	validationValues := 0
	for _, value := range []string{config.ValidationUsername, config.ValidationEmail, config.ValidatorToken} {
		if value != "" {
			validationValues++
		}
	}
	if validationValues != 0 && validationValues != 3 {
		return Config{}, fmt.Errorf("SHAUTH_VALIDATION_USERNAME, SHAUTH_VALIDATION_EMAIL, and SHAUTH_VALIDATOR_TOKEN must be set together")
	}
	entraValues := 0
	for _, value := range []string{config.EntraTenantID, config.EntraClientID, config.EntraClientSecret} {
		if value != "" {
			entraValues++
		}
	}
	if entraValues != 0 && entraValues != 3 {
		return Config{}, fmt.Errorf("ENTRA_TENANT_ID, ENTRA_CLIENT_ID, and ENTRA_CLIENT_SECRET must be set together")
	}
	if config.EntraTenantID != "" && !tenantIDPattern.MatchString(config.EntraTenantID) {
		return Config{}, fmt.Errorf("ENTRA_TENANT_ID must be a specific Microsoft Entra ID tenant UUID")
	}
	if config.AllowInsecureCookies && !loopbackHost(publicURL.Hostname()) {
		return Config{}, fmt.Errorf("SHAUTH_ALLOW_INSECURE_COOKIES=true is permitted only for a loopback development URL")
	}
	if publicURL.Scheme != "https" && (!config.AllowInsecureCookies || !loopbackHost(publicURL.Hostname())) {
		return Config{}, fmt.Errorf("SHAUTH_PUBLIC_URL must use HTTPS; SHAUTH_ALLOW_INSECURE_COOKIES=true is permitted only for a loopback development URL")
	}
	if config.Address == "" {
		config.Address = ":8080"
	}
	if raw := getenv("SHAUTH_BOOTSTRAP_APPS_JSON"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &config.BootstrapApps); err != nil {
			return Config{}, fmt.Errorf("SHAUTH_BOOTSTRAP_APPS_JSON must be valid JSON: %w", err)
		}
	}
	if raw := getenv("SHAUTH_ADMIN_ONLY_CLIENTS"); raw != "" {
		for _, id := range strings.Split(raw, ",") {
			if !nativeClientID.MatchString(id) {
				return Config{}, fmt.Errorf("SHAUTH_ADMIN_ONLY_CLIENTS requires comma-separated client IDs")
			}
			config.AdminOnlyClients = append(config.AdminOnlyClients, id)
		}
	}
	if raw := getenv("SHAUTH_NATIVE_OAUTH_CLIENTS_JSON"); raw != "" {
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&config.NativeOAuthClients); err != nil || !json.Valid([]byte(raw)) {
			return Config{}, fmt.Errorf("SHAUTH_NATIVE_OAUTH_CLIENTS_JSON must be a valid native client list")
		}
		clientIDs := make(map[string]bool)
		for _, app := range config.BootstrapApps {
			clientIDs[app.OIDCClientID] = true
		}
		for _, client := range config.NativeOAuthClients {
			if err := client.Validate(config.AllowInsecureCookies); err != nil {
				return Config{}, fmt.Errorf("invalid native OAuth client: %w", err)
			}
			if clientIDs[client.ID] {
				return Config{}, fmt.Errorf("native OAuth client %q conflicts with another client", client.ID)
			}
			clientIDs[client.ID] = true
		}
	}
	if raw := getenv("SHAUTH_MONITORING_SOURCES_JSON"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &config.MonitoringSources); err != nil {
			return Config{}, fmt.Errorf("SHAUTH_MONITORING_SOURCES_JSON must be valid JSON: %w", err)
		}
		if err := monitoring.ValidateSources(config.MonitoringSources); err != nil {
			return Config{}, fmt.Errorf("SHAUTH_MONITORING_SOURCES_JSON: %w", err)
		}
	}
	// Every closed-API bearer credential authorizes a distinct security
	// boundary, so each one must be long enough to resist guessing and must
	// never be reused for another boundary.
	bearerTokens := []struct{ name, value string }{
		{"SHAUTH_VALIDATOR_TOKEN", config.ValidatorToken},
		{"SHAUTH_VALIDATION_STATUS_TOKEN", config.ValidationStatusToken},
		{"SHAUTH_SESSION_RESET_TOKEN", config.SessionResetToken},
		{"SHAUTH_ADMIN_API_READ_TOKEN", config.AdminAPIReadToken},
		{"SHAUTH_ADMIN_API_WRITE_TOKEN", config.AdminAPIWriteToken},
		{"SHAUTH_TOKEN_HOOK_TOKEN", config.TokenHookToken},
	}
	for _, client := range config.NativeOAuthClients {
		bearerTokens = append(bearerTokens, struct{ name, value string }{
			"native OAuth introspection secret for " + client.ID, client.IntrospectionSecret,
		})
	}
	for index, token := range bearerTokens {
		if token.value == "" {
			continue
		}
		if len(token.value) < 32 {
			return Config{}, fmt.Errorf("%s must contain at least 32 characters", token.name)
		}
		for _, other := range bearerTokens[:index] {
			if other.value == token.value {
				return Config{}, fmt.Errorf("%s must differ from %s", token.name, other.name)
			}
		}
	}
	for name, value := range map[string]string{
		"DATABASE_URL":                 config.DatabaseURL,
		"GITHUB_CLIENT_ID":             config.GitHubClientID,
		"GITHUB_CLIENT_SECRET":         config.GitHubClientSecret,
		"GITHUB_DEVELOPER_TEAM":        config.GitHubDeveloperTeam,
		"GITHUB_ADMIN_TEAM":            config.GitHubAdminTeam,
		"SHAUTH_SES_REGION":            config.SESRegion,
		"SHAUTH_INVITATION_EMAIL_FROM": config.InvitationEmailFrom,
		// Without the token hook a refreshed token keeps the role and
		// account state it was first issued with, so it is not optional.
		"SHAUTH_TOKEN_HOOK_TOKEN": config.TokenHookToken,
	} {
		if value == "" {
			return Config{}, fmt.Errorf("%s must be set", name)
		}
	}
	return config, nil
}

func loopbackHost(host string) bool {
	host = strings.Trim(strings.ToLower(host), "[]")
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "::1" || net.ParseIP(host).IsLoopback()
}

func requiredURL(getenv func(string) string, name string) (*url.URL, error) {
	rawURL := getenv(name)
	if rawURL == "" {
		return nil, fmt.Errorf("%s must be set", name)
	}
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("%s must be an absolute URL", name)
	}
	return parsed, nil
}

// FromEnvironment loads production configuration from the process environment.
func FromEnvironment() (Config, error) {
	return Load(os.Getenv)
}
