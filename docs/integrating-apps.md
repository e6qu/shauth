# Integrating an application

An application, or relying party, signs people in through Shauth with standard
OIDC. To appear in Shauth's app catalog it must also publish a few pages that
let Shauth prove sign-in and global logout work.
[Implemented standards](architecture.md#implemented-standards) · [Sign-in sequence](architecture.md#sign-in-sequence) · [Sign-out sequence](architecture.md#sign-out-sequence)

Every coordinate below must use the application's own origin (one scheme, host
and port). Use HTTPS in production.

## 1. Register an OIDC client

Register it under **Admin → OAuth clients**, through `POST /internal/oidc-clients`,
or with `SHAUTH_BOOTSTRAP_APPS_JSON`.

| Field | Value |
|---|---|
| `client_id`, `client_secret` | A confidential client. The secret is write-only: Shauth never shows it again. Store the same value in the application's own secret store. |
| `redirect_uris` | Exact callback URLs. |
| `post_logout_redirect_uris` | For a catalog app, exactly one value: `https://<app>/auth/shauth/logout/complete`. |
| `frontchannel_logout_uri` and/or `backchannel_logout_uri` | At least one. Back-channel is preferred. |

The application then:

- discovers the issuer from `https://<shauth>/.well-known/openid-configuration`;
- uses the authorization code flow with PKCE and the default `query` response
  mode (`form_post` is not offered, because Shauth's content policy forbids the
  page it needs);
- validates the issuer, audience, signature, expiry and nonce of each ID token;
- verifies access tokens, which are JWTs, against the published keys;
- keeps the ID token's `sid` so a logout notification can end the right local
  sessions.

Claims: `sub`, `preferred_username`, `email`, `email_verified`, `role`
(`admin` or `developer`).

### Native OAuth clients

Configure public clients such as a CLI through the runtime-only
`SHAUTH_NATIVE_OAUTH_CLIENTS_JSON` setting. Each entry has these fields.

| Field | Value |
|---|---|
| `client_id`, `name` | Public identifier and consent-screen name |
| `redirect_uri` | Exact loopback HTTP callback with an IP address or localhost, port and path |
| `additional_redirect_uris` | Optional list of up to 15 other exact loopback callbacks |
| `resource_path` | Optional API endpoint path beginning with a slash |
| `audience` | HTTPS origin of the API that can accept the access token |
| `scopes` | Application-specific resource permissions |
| `introspection_secret` | At least 32 characters, injected into Shauth and the protected API only |

Shauth registers the application as a public OAuth client, outside the browser
catalog. Native clients use the issuer's discovery document and request
`openid`, `offline_access` and the required resource scope, with the
registered origin as the audience. Use the authorization code grant with
S256 PKCE in an external browser, or the RFC 8628 device authorization flow
with the advertised device authorization endpoint. Configure Hydra's
`URLS_DEVICE_VERIFICATION` as Shauth's `/oauth/device` page and
`URLS_DEVICE_SUCCESS` as `/oauth/device/complete`. The user submits the code
on the verification page and returns to the application after consent.
Keep refresh credentials
separate from editable client configuration.

For a client protecting one endpoint, configure a distinct client ID and
introspection secret. The resource is the registered origin followed by
`resource_path`. Send its full URL as the [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
`resource` parameter in the browser request to `GET /oauth2/auth` and the
form-encoded code exchange at `POST /oauth2/token`. Include the same
`client_id` and `redirect_uri` in both requests. Supply the S256 challenge
in the browser and the matching `code_verifier` with the code exchange.
Shauth maps the resource to the registered Hydra audience. A different target, including
the bare origin, cannot obtain a token for the endpoint.

The protected resource calls `POST /oauth2/introspect` using HTTP Basic
authentication. The username is the registered public client ID and the
password is the resource's introspection secret. Submit the access token in a
form-encoded `token` field. Shauth checks the matching client and audience
with Ory Hydra and confirms that the associated Shauth login session is still
active. A token issued to another resource, or revoked by global logout,
returns `active: false`.

## 2. Handle logout

**Signing out.** Clear the local session, then send the browser to:

```
https://<shauth>/oauth2/sessions/logout
    ?id_token_hint=<id token>
    &post_logout_redirect_uri=https://<app>/auth/shauth/logout/complete
```

Use a navigation, not a cross-origin POST. If the local session has already
expired and there is no ID token, send the browser to
`https://<shauth>/logout?client_id=<client>` instead.

**Logout bridge.** `GET /auth/shauth/logout/complete` on the app redirects to
`https://<shauth>/oauth/logout/complete`, keeping the query string. Shauth then
redirects once to the app's `signed_out_url`.

**Notifications**

- On a signed back-channel logout token, validate it (including `exp`, and
  reject replays), then end every local session with that `sid`.
- On a front-channel request, check `iss` and `sid` and do the same.
- Both must be idempotent.

## 3. Register the app in the catalog

Register it under **Admin → Apps** or through `POST /internal/apps`. The OIDC
client must already exist.

| Field | Requirement |
|---|---|
| `slug`, `name`, `description` | Display and addressing. |
| `oidc_client_id` | The client from step 1. |
| `launch_url` | The normal signed-in UI. It must show the user as `data-shauth-user="<username>"` and offer a real logout control marked `data-shauth-sign-out`. |
| `health_url` | Answers 2xx while the application can serve requests. Shauth polls it. |
| `validation_url` | An authenticated page showing `data-testid` fields `validation-username`, `validation-email`, `validation-role` and `validation-release`. |
| `signed_out_url` | A page that survives reloads and offers an accessible **Sign in with Shauth** control. |
| `release_revision` | The deployed commit (12–64 lowercase hex characters) or a `sha256:` digest. Moving labels such as `main` are rejected. |
| `monitoring_url` | Optional. An [observation source](operations.md#monitoring-sources), read server-side with `monitoring_token`. |

The [gateway](gateway.md) implements all of these pages for an application
behind it.

## 4. Browser validation

Shauth queues two real Chromium checks when an app is registered and whenever
its release, coordinates or OIDC client change:

- **catalog:** enters through Shauth's Apps page;
- **direct:** enters through the app's `launch_url`.

Each check, in order:

1. Signs in and confirms the identity on the app's pages.
2. Opens a second application, the *witness*, through silent SSO.
3. Signs out from the app and checks that both applications and Shauth are
   signed out and that the browser lands on `signed_out_url`.
4. Probes the logout bridge with hostile and replayed requests.
5. Signs in again and signs out from Shauth.
6. Checks that the account can still sign in afterwards.

A deployment without a second registered app on a different origin always
reports red, because global logout cannot be proven with one application.

Results are 🟢 Passed, 🔴 Failed or 🟡 Ongoing, per direction, on the Apps and
admin pages and through the [API](api.md#applications). Any signed-in user can
re-run them.

**Queue limits**

- At most three checks run at once.
- An app is never a target and a witness at the same time.
- A repeated request joins the run already queued or running.

**The validator's identity**

- It signs in as a dedicated, non-administrative account with no password and
  no federated login.
- It uses its bearer token (`SHAUTH_VALIDATOR_TOKEN`) to mint single-use,
  short-lived browser bootstrap links. Shauth stores only their hashes.
- Neither credential is ever sent to an application.

## Bootstrap configuration

`SHAUTH_BOOTSTRAP_APPS_JSON` registers clients and catalog entries at start-up.
It is idempotent, and it never takes over a slug or client that an
administrator created. It is a JSON array of the fields above plus the client
fields:

```json
[{
  "slug": "example-app",
  "name": "Example app",
  "description": "What the application is for.",
  "oidc_client_id": "example-app",
  "oidc_client_secret": "<at least 32 characters>",
  "redirect_uris": ["https://app.example.com/auth/callback"],
  "post_logout_redirect_uris": ["https://app.example.com/auth/shauth/logout/complete"],
  "backchannel_logout_uri": "https://app.example.com/auth/backchannel-logout",
  "launch_url": "https://app.example.com/",
  "health_url": "https://app.example.com/auth/healthz",
  "validation_url": "https://app.example.com/auth/validation",
  "signed_out_url": "https://app.example.com/auth/signed-out",
  "release_revision": "0123456789ab"
}]
```

Shauth refuses to start if an entry breaks any of the rules above, or if the
stored client no longer matches it.
