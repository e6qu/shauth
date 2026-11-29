# Shauth

Shauth is an OpenID Connect identity provider for a group of web applications.
One sign-in to Shauth signs a person in to every registered application, and
signing out of any one of them signs them out of all of them.

[Product website](https://e6qu.github.io/shauth/) ·
[Interactive demo](https://e6qu.github.io/shauth/demo/) ·
[Documentation](https://e6qu.github.io/shauth/docs/) ·
[Storybook](https://e6qu.github.io/shauth/storybook/) ·
[OpenAPI](https://e6qu.github.io/shauth/openapi.json)

The demo uses synthetic data stored only in your browser. Explore users,
invitations, shared sessions, and global logout without a live account.

- **Sign-in sources:** GitHub, an optional single Microsoft Entra ID tenant, and
  local accounts created by an administrator or by invitation.
- **Issuer:** [Ory Hydra](https://www.ory.sh/hydra/) v26.2.0, with two patches
  (see [`third_party/hydra-v26.2.0`](third_party/hydra-v26.2.0/README.md)),
  issues and revokes every OAuth token. Shauth serves Hydra's public endpoints
  from its own origin.
- **State:** accounts, browser sessions, invitations, access rules and the audit
  log live in PostgreSQL.
- **Administration:** a server-rendered HTMX interface, plus a JSON API with
  separate read and write credentials.
- **App checks:** a Chromium validator signs in to each registered application
  and out again, and reports whether single sign-on and global logout really
  work.

Applications integrate only with Shauth's OIDC issuer, never with GitHub or
Entra ID directly. An application that cannot speak OIDC itself can sit behind
the bundled [relying-party gateway](docs/gateway.md).

## Images

`ghcr.io/e6qu/shauth:<sha12>` contains:

| Binary | Purpose |
|---|---|
| `/shauth` | The identity service and administration interface. |
| `/hydra` | The patched Ory Hydra. |
| `/shauth-migrate` | Applies Shauth's PostgreSQL migrations. |
| `/shauth-gateway` | OIDC gateway for an application without its own OIDC client. |
| `/shauth-healthcheck` | Container health probe. |

`ghcr.io/e6qu/shauth-validator:<sha12>` is the browser validator
(`Dockerfile.validator`, `validator/`).

Both are multi-architecture (amd64, arm64) and tagged only by the 12-character
commit. There is no `latest` tag.

## Quick start

```sh
go test ./...                                   # unit tests
./scripts/test-stack.sh                         # whole stack plus every browser test
SHAUTH_HOST_PORT=18080 ./scripts/test-stack.sh  # if port 8080 is taken
```

See [docs/development.md](docs/development.md) for requirements and details.

## Documentation

| Page | Contents |
|---|---|
| [Architecture](docs/architecture.md) | Sign-in, sessions, tokens, logout and access rules. |
| [Integrating an application](docs/integrating-apps.md) | What an application registers and implements, and how Shauth checks it. |
| [Relying-party gateway](docs/gateway.md) | Putting an application without OIDC support behind Shauth. |
| [API](docs/api.md) | The JSON administration, catalog and observability endpoints. |
| [Operations](docs/operations.md) | Configuration, monitoring sources, images and deployment. |
| [Development](docs/development.md) | Repository layout, tests and CI. |
| [Public demo](docs/demo.md) | GitHub Pages publication, interface captures, and browser checks. |
| [Terraform module](terraform/README.md) | An Amazon ECS deployment of Shauth. |
| [Agent guidelines](AGENTS.md) | Rules for anyone, human or agent, changing this repository. |

## Dependency release policy

Dependency updates wait at least 24 hours after their registry release timestamp.
Dependabot applies a one-day cooldown and opens one weekly PR for eligible
version updates across ecosystems, including the website and Storybook packages.
The Compose PostgreSQL image receives updates within major version 18. The
image-pin CI check requires a digest-pinned PostgreSQL 18 image.
`node scripts/check-dependency-age.mjs origin/main` checks changed Go modules,
npm lock entries, Terraform providers,
pinned GitHub Actions, and official container-image selections. CI runs this
check before the integration jobs; it also covers security-update PRs, which
Dependabot's own cooldown excludes. Registry failures and missing timestamps fail
the check. Go uses the version timestamp returned by the public module proxy;
a delay reduces exposure to newly published packages but does not establish trust
in their contents. Keep immutable image/action pins and checksum verification.
