<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Agent tokens from Keycloak, Entra ID and Okta -->
<!-- description: Configure the gateway to accept agents' OAuth tokens from Keycloak, Microsoft Entra ID or Okta, and what to check when one of their tokens is refused. -->

# 9. Agents' tokens from Keycloak, Entra ID and Okta

The gateway accepts an agent's request when its bearer token is signed
by a listed issuer, is in date, names the gateway's `resource` as its
audience and grants the required `scopes` (chapter 5; every key is at
the top of [`agents.rs`](../../crates/tw-cli/src/agents.rs)). Each
provider below needs the same three things from its side: the issuer
string exactly as its tokens carry it, its key set URL, and an access
token whose `aud` is the gateway's `resource`.

How the gateway reads the claims each provider uses:

| What the gateway reads | Keycloak | Entra ID | Okta |
| :--- | :--- | :--- | :--- |
| Scopes | `scope` | `scp`, space-separated | `scp`, an array |
| Agent (client) | `azp` | `appid` (v1 tokens) | `cid` |
| A client acting for itself | `preferred_username` `service-account-<client>` | `idtyp` `app` (an optional claim to add) | `sub` is the client id |
| Signature | RS256 | RS256 | RS256 |

`scope` is read first when a token has it; `scp` only when it does not.
The client claim is what tool policy matches as `agent`. The next row
is how the gateway tells a client-credentials token from a user's, for
`user_tools` (chapter 5); Keycloak's is checked live, the others by unit
tests. For a provider that marks clients another way, name its claim
on the issuer: `client_claim = { name = "token_use", value = "client" }`
under `[[agents.issuers]]`, for a claim that is that value or an array
holding it. Without one, its clients read as users.

**Tested:**

- **Keycloak, live:** the walkthrough below against Keycloak 26.8.2
  (`scripts/identity-e2e.sh keycloak`). A realm is set up exactly as
  described, and its client-credentials tokens go through `[agents]` as
  a gateway loads it. The token with `mcp` is accepted and names its
  client; one without is refused; a gateway with another `resource`
  refuses the first.
- **Entra ID's key set, live:** a gateway loads the keys published at
  `https://login.microsoftonline.com/<tenant>/discovery/keys` (RSA, no
  `alg`).
- **Entra ID and Okta tokens:** by unit tests, with claims shaped as
  each provider documents them (`auth::jwt`). To check your own tenant
  or org end to end, `scripts/oidc-live.sh entra` or `okta` takes a
  client-credentials token from it and runs the same test as for
  Keycloak; the variables it needs are at its top.

## Keycloak

In the realm that issues agents' tokens:

1. Create a client scope `mcp` and, in it, an **Audience** mapper with
   **Included Custom Audience** set to the gateway's `resource`, added
   to the access token. Without it, Keycloak's access tokens name
   `account` as their audience and the gateway refuses them.
2. Give each agent's client the `mcp` scope (default or optional; an
   optional scope must be requested).

```toml
[agents]
resource = "https://mcp.example.org"
scopes = ["mcp"]

[[agents.issuers]]
issuer = "https://keycloak.example.org/realms/agents"
jwks_uri = "https://keycloak.example.org/realms/agents/protocol/openid-connect/certs"
```

## Entra ID

The gateway requires `aud` to equal its `resource`, a URL. Entra ID's
v2.0 access tokens name the API's application (client) ID, a GUID, as
their audience; its v1.0 tokens name the Application ID URI the client
asked for. So the API registration issues v1.0 tokens, and its
Application ID URI is the gateway's `resource`:

1. Register an application for the gateway. Under **Expose an API**, set
   the Application ID URI to the gateway's `resource` (an `https://` URI
   on a domain verified in the tenant) and add a scope, `mcp`.
2. In its manifest, leave `requestedAccessTokenVersion` (formerly
   `accessTokenAcceptedVersion`) at `null` or `1`.
3. Give each agent's application permission to that scope, and have it
   ask for `<resource>/mcp`.

```toml
[agents]
resource = "https://mcp.example.org"
scopes = ["mcp"]

[[agents.issuers]]
issuer = "https://sts.windows.net/<tenant-id>/"
jwks_uri = "https://login.microsoftonline.com/<tenant-id>/discovery/keys"
```

A v1.0 token's `scp` holds the scope's own name (`mcp`). Tokens for
an application, rather than a user, carry `roles` instead of `scp`;
the gateway does not read `roles` as scopes, so leave `scopes` empty
for those and decide what they may call in tool policy, by `agent`.

An application's token reads as a client only with the `idtyp` claim:
under **Token configuration**, add the optional claim `idtyp` to access
tokens. Without it, the gateway reads it as a user's, and `user_tools`
does not stop it.

## Okta

Use a custom authorization server: tokens from the org authorization
server are meant for Okta's own APIs and cannot be checked by a third
party.

1. Create an authorization server whose **Audience** is the gateway's
   `resource`, and add a scope `mcp` to it.
2. Add an access policy and a rule that grant `mcp` to each agent's
   client.

```toml
[agents]
resource = "https://mcp.example.org"
scopes = ["mcp"]

[[agents.issuers]]
issuer = "https://example.okta.com/oauth2/<authorization-server-id>"
jwks_uri = "https://example.okta.com/oauth2/<authorization-server-id>/v1/keys"
```

## When a token is refused

The gateway answers 401 with `WWW-Authenticate` naming the reason, and
the audit log records it ([errors.md](../errors.md)). The usual causes:
an `issuer` that differs from the token's `iss` by a trailing slash,
an audience that is not exactly the `resource`, and a scope requested
under another name. Decode a token's claims, without checking it, to
compare: `cut -d. -f2 <<<"$TOKEN" | tr '_-' '/+' | base64 -d`.
