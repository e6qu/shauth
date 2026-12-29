# Shauth

Shauth is free software under the [GNU Affero General Public License](LICENSE), version 3 or any later version (`AGPL-3.0-or-later`).

Shauth provides single sign-on and coordinated sign-out for registered
applications. Use GitHub, a configured Microsoft Entra ID tenant, or a local
account to sign in.
Administrators manage accounts, invitations, access rules, and sessions in
one place.

[Website](https://e6qu.github.io/shauth/) · [Try the demo](https://e6qu.github.io/shauth/demo/) · [Documentation](https://e6qu.github.io/shauth/docs/) · [Storybook](https://e6qu.github.io/shauth/storybook/) · [OpenAPI](https://e6qu.github.io/shauth/openapi.json)

![Shauth sign-in page with GitHub and local account options](docs/images/sign-in.png)

## How it works

Applications sign in through Shauth’s OpenID Connect 1.0 issuer. Shauth manages
accounts and sessions in PostgreSQL, and Ory Hydra issues OAuth 2.0 tokens.
The Chromium validator tests sign-in and global sign-out for registered apps.

[Architecture diagram](docs/architecture.md#architecture-diagram) · [Sign-in sequence](docs/architecture.md#sign-in-sequence) · [Sign-out sequence](docs/architecture.md#sign-out-sequence) · [Implemented standards](docs/architecture.md#implemented-standards)

## Request access to an app

Choose **Request app access with GitHub** on the sign-in page. New requesters
need a GitHub account with a verified primary email. Existing users can choose
**Apps → Request app access**. Select an app and return to check its status.
An approved app appears under **Apps**.

Administrators use **Administration → Access requests** to approve, deny or
revoke a request. Approval covers one registered app. It grants the developer
role inside that app only. A newcomer gets no general developer or admin role.
Existing role and team permissions still apply. Revoking a grant ends the
user's sessions. See [limits and API access](docs/api.md#application-access-requests).

## Get started

| Goal | Guide |
| --- | --- |
| Connect a web app or CLI | [Integrate with Shauth](docs/integrating-apps.md) · [OIDC gateway](docs/gateway.md) |
| Run Shauth and its validator | [Deployment](docs/operations.md#deployment) · [Container images](docs/operations.md#images) · [Terraform module](terraform/README.md) |
| Use the administration API | [API reference](docs/api.md) |
| Develop and test | [Local setup and CI](docs/development.md) · [Agent guidelines](AGENTS.md) |

Run `./scripts/test-stack.sh` to test Shauth with PostgreSQL, Hydra, and Chromium.

## License

You can redistribute and modify Shauth under the terms of the GNU Affero
General Public License as published by the Free Software Foundation, either
version 3 of the License or, at your option, any later version.

Shauth is distributed without any warranty, including the implied warranties
of merchantability or fitness for a particular purpose. See [LICENSE](LICENSE)
for the complete terms. Third-party components retain their own licenses.
