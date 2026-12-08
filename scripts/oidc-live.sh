#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Agents' tokens from a live Entra ID tenant or Okta org, set up as manual
# chapter 9 says, through [agents] as a gateway loads it:
#
#   scripts/oidc-live.sh entra
#   scripts/oidc-live.sh okta
#
# It takes a client-credentials token for an agent's client and runs the
# ignored test agents::tests::a_live_issuers_tokens_are_checked: the
# issuer's key set fetched over HTTPS, the token accepted for the
# gateway's resource, its client named. The values come from the
# environment, so no secret is written to a file:
#
#   TW_OIDC_RESOURCE        the gateway's resource (Entra ID: the API's
#                           Application ID URI; Okta: the authorization
#                           server's audience)
#   entra: TW_ENTRA_TENANT, TW_ENTRA_CLIENT_ID, TW_ENTRA_CLIENT_SECRET
#          (an app-only token: it carries roles, not scp, so no scope is
#          required; the API's manifest must issue v1.0 tokens)
#   okta:  TW_OKTA_DOMAIN (example.okta.com), TW_OKTA_AUTH_SERVER,
#          TW_OKTA_CLIENT_ID, TW_OKTA_CLIENT_SECRET, TW_OKTA_SCOPE
#          (default mcp; required on the token)
set -euo pipefail

provider="${1:?usage: oidc-live.sh entra|okta}"
: "${TW_OIDC_RESOURCE:?set TW_OIDC_RESOURCE to the resource of the gateway}"

# The claims of token $1, unchecked, for the report.
claims() {
  local part="${1#*.}"; part="${part%%.*}"
  part="$(tr '_-' '/+' <<<"$part")"
  while (( ${#part} % 4 )); do part+='='; done
  base64 -d <<<"$part" 2>/dev/null |
    jq -c '{iss, aud, ver, scp, roles, appid, cid, azp, client_id}'
}

case "$provider" in
  entra)
    : "${TW_ENTRA_TENANT:?}" "${TW_ENTRA_CLIENT_ID:?}" "${TW_ENTRA_CLIENT_SECRET:?}"
    token="$(curl -fsS "https://login.microsoftonline.com/$TW_ENTRA_TENANT/oauth2/v2.0/token" \
      -d grant_type=client_credentials --data-urlencode "client_id=$TW_ENTRA_CLIENT_ID" \
      --data-urlencode "client_secret=$TW_ENTRA_CLIENT_SECRET" \
      --data-urlencode "scope=${TW_OIDC_RESOURCE%/}/.default" | jq -r .access_token)"
    export TW_OIDC_ISSUER="https://sts.windows.net/$TW_ENTRA_TENANT/"
    export TW_OIDC_JWKS="https://login.microsoftonline.com/$TW_ENTRA_TENANT/discovery/keys"
    export TW_OIDC_CLIENT="$TW_ENTRA_CLIENT_ID"
    unset TW_OIDC_SCOPE ;;
  okta)
    : "${TW_OKTA_DOMAIN:?}" "${TW_OKTA_AUTH_SERVER:?}" "${TW_OKTA_CLIENT_ID:?}" "${TW_OKTA_CLIENT_SECRET:?}"
    base="https://$TW_OKTA_DOMAIN/oauth2/$TW_OKTA_AUTH_SERVER"
    token="$(curl -fsS "$base/v1/token" -u "$TW_OKTA_CLIENT_ID:$TW_OKTA_CLIENT_SECRET" \
      -d grant_type=client_credentials --data-urlencode "scope=${TW_OKTA_SCOPE:-mcp}" |
      jq -r .access_token)"
    export TW_OIDC_ISSUER="$base" TW_OIDC_JWKS="$base/v1/keys"
    export TW_OIDC_CLIENT="$TW_OKTA_CLIENT_ID" TW_OIDC_SCOPE="${TW_OKTA_SCOPE:-mcp}" ;;
  *) echo "oidc-live: unknown provider $provider" >&2; exit 2 ;;
esac

[[ -n "$token" && "$token" != null ]] || { echo "oidc-live: no token from $provider" >&2; exit 1; }
echo "oidc-live: $provider token claims: $(claims "$token")"
unset TW_OIDC_CA TW_OIDC_TOKEN_UNSCOPED
TW_OIDC_TOKEN="$token" cargo test --locked -q -p tunnelward --bin tunnelward -- \
  --ignored --exact agents::tests::a_live_issuers_tokens_are_checked
