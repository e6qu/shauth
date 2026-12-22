# Architecture

## Architecture diagram

```mermaid
flowchart LR
    Browser[Browser] --> App[Registered web application]
    Browser --> Shauth[Shauth public HTTPS issuer]
    App --> Shauth
    Native[Native application or CLI] --> Shauth
    Shauth <-->|Upstream sign-in| Provider[GitHub or Microsoft Entra ID]
    Shauth -->|Proxied OAuth and OIDC requests| Hydra[Ory Hydra]
    Shauth -->|Private admin API| Hydra
    Hydra -->|Token hook| Shauth
    Shauth --> IdentityDB[(PostgreSQL identity database)]
    Hydra --> OAuthDB[(PostgreSQL OAuth database)]
```

Shauth is the public HTTPS entry point. It serves Hydra's discovery,
authorization, token, revocation, and UserInfo (`/userinfo`) endpoints from
the same origin.
Hydra's private admin API handles login, consent, and logout decisions from
Shauth. Hydra calls Shauth's token hook before issuing a token.
[Application integration](integrating-apps.md)

## Implemented standards

| Standard | Shauth support |
| --- | --- |
| [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) and [Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) | Authorization code sign-in, ID tokens, UserInfo, published signing keys, and issuer metadata at `/.well-known/openid-configuration`. |
| [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749.html), [PKCE](https://www.rfc-editor.org/rfc/rfc7636.html), and [OAuth for Native Apps](https://www.rfc-editor.org/rfc/rfc8252.html) | Hydra handles grants and token exchange. Native clients can use an external browser with S256 PKCE and a registered loopback callback. |
| [OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.html) | A native client displays a user code. The user signs in and approves it in Shauth while the client polls Hydra for tokens. |
| [OAuth 2.0 Token Introspection](https://www.rfc-editor.org/rfc/rfc7662.html) and [Token Revocation](https://www.rfc-editor.org/rfc/rfc7009.html) | Registered resource servers can check native-client access tokens at `/oauth2/introspect`. Hydra handles revocation through `/oauth2/revoke`. |
| [OIDC RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html), [Front-Channel Logout](https://openid.net/specs/openid-connect-frontchannel-1_0.html), and [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) | An application can start sign-out. Shauth and Hydra end correlated sessions and notify registered logout endpoints. |

## Sign-in sequence

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Registered web application
    participant S as Shauth HTTPS issuer
    participant H as Ory Hydra
    B->>A: Open the application
    A-->>B: Redirect with authorization request and PKCE challenge
    B->>S: GET /oauth2/auth
    S->>H: Forward authorization request
    H-->>B: Redirect to Shauth with login challenge
    B->>S: Open the Shauth login handler
    alt Active Shauth session can be reused
        S->>S: Verify the browser session
    else Sign-in is required
        B->>S: Sign in with an upstream provider or local password
    end
    S->>H: Accept the login challenge
    H-->>B: Redirect to Shauth with consent challenge
    B->>S: Open the Shauth consent handler
    S->>H: Accept trusted or approved consent
    H-->>B: Redirect to the registered callback with a code
    B->>A: Deliver the code
    A->>S: Exchange the code and PKCE verifier
    S->>H: Forward the token request
    H->>S: Check account and session through the token hook
    H-->>S: Return tokens
    S-->>A: Deliver the token response
```

Catalog apps receive trusted consent. Other clients show the requested
permissions and receive `access_denied` if the user declines.

**Upstream providers**

- GitHub is the only GitHub OAuth callback (`/oauth/github/callback`). Each
  application has its own Shauth client, never a GitHub one.
- GitHub and Entra ID requests use PKCE (S256) and a state cookie. Entra ID
  also uses a nonce, and its ID token is verified for signature, issuer,
  audience, tenant and nonce.
- Cancelling at the provider returns the person to the sign-in page with
  their destination kept.
- An Entra ID identity links to an existing account by email only when both
  addresses are verified. Otherwise the sign-in is refused.

**Email verification:** `email_verified` in tokens and UserInfo always comes
from the stored identity.

- Local accounts are attested by an administrator.
- GitHub accounts use GitHub's primary verified address.
- Entra ID addresses count as verified only when the ID token carries a
  verified `email` claim.

**Passwords**

- Ten failures for one username, or fifty from one address, within fifteen
  minutes block further password attempts until those failures age out.
- Unknown, disabled and password-less accounts take as long to refuse as a
  wrong password, so timing does not reveal which usernames exist.

**Re-authentication:** Shauth honours `prompt=login` and `max_age`. Signing in
again replaces the browser's previous Shauth session. Signing in as a different
account also ends the previous account's application sessions.

## Access rules

There are two roles, `admin` and `developer`. A local account's role is set by
an administrator. A GitHub account's role comes from access rules, which are
evaluated at every GitHub sign-in:

- A rule matches a GitHub team, an organization, or one user.
- A user rule is bound to the account's numeric GitHub ID, so a renamed or
  re-registered login never matches it.
- Only accepted organization memberships count.
- An `admin` rule beats a `developer` rule.
- No matching rule means no access.

Rules change in three ways:

- When a sign-in finds an account no longer admitted, or no longer an
  administrator, its sessions and tokens are revoked.
- Deleting a rule revokes the sessions of every account it could have
  admitted. Each of those accounts is evaluated again at its next sign-in.
- `GITHUB_ADMIN_TEAM` and `GITHUB_DEVELOPER_TEAM` seed the first two rules.
  After that, rules are edited in the interface.

## Sessions and tokens

| Layer | Owner | Default lifetime |
|---|---|---|
| Shauth browser session | PostgreSQL | 30 days absolute, 12 hours idle |
| OIDC single sign-on session | Hydra | 30 days |
| Access token (JWT) | Hydra | 15 minutes |
| ID token | Hydra | 15 minutes |
| Refresh token | Hydra | 30 days |

Administrators change these on the session policy page or through the API.
Shauth applies the token lifetimes to every Hydra client.

**Token hook.** Before Hydra issues any token, refreshes included, it calls
`POST /internal/hydra/token-hook`. Shauth reads the account again. If Shauth
cannot answer, Hydra issues nothing.

- A disabled or deleted account gets no token.
- A token whose Shauth sign-in session has ended gets no token.
- New tokens carry the account's current role and email.
- Client-credentials tokens, which act for the client rather than a person,
  pass unchanged.

**Access token checks.** Web applications can verify JWTs against Hydra's
published keys. A signature can still verify after a session is revoked, so
applications that need to react immediately subscribe to back-channel logout.
APIs configured for native clients use [token introspection](integrating-apps.md#native-oauth-clients)
to check that the token belongs to their audience and its Shauth session is active.

**GitHub roles.** A role that depends on GitHub membership is re-checked at the
next GitHub sign-in. Shauth does not keep the person's GitHub token.

## Logout

Every logout ends the Shauth browser session and every correlated application
session.

| Started by | Path |
|---|---|
| An application, with an ID token | Browser goes to `/oauth2/sessions/logout?id_token_hint=…&post_logout_redirect_uri=<the app's logout bridge>`. |
| An application whose own session already ended | Browser goes to `/logout?client_id=<client>`. Shauth asks for confirmation, then returns to that app's signed-out page. If no one is signed in, it returns straight away. |
| A person in Shauth | The sign-out button (a same-origin POST). |
| An administrator | Ending one session, all of an account's sessions, or disabling the account. |

In each case Shauth revokes the correlated Hydra login sessions by `sid`, and
Hydra notifies every application session that shared them:

- signed back-channel logout tokens, which Shauth's patch gives an `exp` claim;
- front-channel logout requests, where the client registered a front-channel
  URI.

Then Shauth deletes the remaining login and consent state, which revokes the
refresh tokens.

Application-initiated logout returns to the application through its logout
bridge (`/auth/shauth/logout/complete` on the app's origin). The bridge passes
back to Shauth's one-time `/oauth/logout/complete`, which redirects to the
app's registered signed-out page. A logout that cannot reach Hydra is recorded
and retried. `GET /api/v1/logout-grants` lists outstanding ones.

### Sign-out sequence

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Application that started sign-out
    participant S as Shauth HTTPS issuer
    participant H as Ory Hydra
    participant R as Registered applications
    A-->>B: Redirect to the issuer's end-session endpoint
    B->>S: GET /oauth2/sessions/logout
    S->>H: Forward the end-session request
    H-->>B: Redirect with the validated logout challenge
    B->>S: Open the Shauth logout handler
    S->>S: End the Shauth browser session
    S->>H: Accept logout for the correlated session
    H-->>R: Send signed back-channel logout when registered
    opt Front-channel logout is registered
        H-->>B: Deliver browser logout requests
        B->>R: Clear the corresponding application sessions
    end
    B->>A: Open the registered logout bridge
    A-->>B: Redirect to Shauth's one-time completion endpoint
    B->>S: Complete logout
    S->>H: Finalize the correlated login and consent revocation
    S-->>B: Redirect to the application's signed-out page
```

## One implementation per operation

Every administrative state change lives once, in
`internal/app/operations.go`. The browser handlers and the JSON API both parse
input, call that operation, and render its result. Validation, audit records
and safety rules therefore apply to both. For example, neither will let an
administrator disable their own account.

## Browser interface

- Pages are server-rendered with embedded HTMX 2.0.8, served from Shauth's
  origin with Subresource Integrity. There are no third-party asset hosts.
- Every form works without JavaScript and carries its CSRF token from the
  server.
- Every page supports light and dark themes and keyboard operation, and lays
  out from 320 px wide upwards.
- A form rejection marks the offending field and is announced to assistive
  technology.
- Every page footer shows the build revision and the time the deployment
  started.

## Pages

Every state-changing form posts to the URL shown in the right-hand column. All
forms carry a CSRF token.

| Page | Who | Form actions |
|---|---|---|
| `/` | Everyone | |
| `/login`, `/logout`, `/signed-out` | Everyone | `POST /login`, `POST /logout` |
| `/accept-invitation` | Invitees | `POST /accept-invitation` |
| `/account` | Signed in | `POST /account/sessions/{id}/revoke` |
| `/apps` | Signed in | `POST /apps/{id}/validate`. `/apps/{id}/validation` is the live status fragment. |
| `/admin` | Admins | |
| `/admin/users`, `/admin/users/{id}` | Admins | `POST /admin/users`, `/admin/users/{id}/disable`, `/admin/users/{id}/enable`, `/admin/users/{id}/sessions/revoke`. `/admin/users/{id}/sessions` redirects to the account page. |
| `/admin/sessions` | Admins | `POST /admin/sessions/{id}/revoke` |
| `/admin/invitations` | Admins | `POST /admin/invitations`, `/admin/invitations/{id}/revoke` |
| `/admin/clients` | Admins | `POST /admin/clients`, `/admin/clients/{id}/delete` |
| `/admin/apps`, `/admin/apps/{slug}` | Admins | `POST /admin/apps`, `/admin/apps/{id}/delete` |
| `/admin/github` | Admins | `POST /admin/github`, `/admin/github/{id}/delete` |
| `/admin/connectors` | Admins | |
| `/admin/session-policy` | Admins | `POST /admin/session-policy` |
| `/admin/audit`, `/admin/logs`, `/monitoring` | Admins | |

Hydra and the upstream providers use these:

| Route | Purpose |
|---|---|
| `/oauth/login`, `/oauth/consent`, `/oauth/logout`, `/oauth/error` | Hydra's login, consent, logout and error URLs. `POST /oauth/consent` records a consent decision. |
| `/oauth/logout/complete` | One-time return from an application's logout bridge. |
| `/oauth/github`, `/oauth/github/callback` | GitHub sign-in. |
| `/oauth/entra`, `/oauth/entra/callback` | Microsoft Entra ID sign-in. |
| `/validator/bootstrap` | Exchanges a validator bootstrap link for a browser session. |
