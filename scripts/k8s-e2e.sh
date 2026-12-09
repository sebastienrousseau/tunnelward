#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The Helm chart on a real cluster, behind the Kubernetes Gateway API,
# with certificates from cert-manager as manual chapter 4 sets them up:
#
#   scripts/k8s-e2e.sh
#
# In Docker it starts k3s (which installs the Gateway API definitions and
# Traefik), turns on Traefik's Gateway API provider and installs
# cert-manager. A CA ClusterIssuer issues the gateway's certificate and
# the connector's SVID (chapter 4's Certificate, as written). A Gateway
# with a TLS passthrough listener for connectors and an HTTP listener for
# agents takes the chart's TLSRoute and HTTPRoute. It checks that:
#   1. the connector, in a pod mounting its SVID Secret, registers
#      through the TLSRoute, so mutual TLS ends at the gateway;
#   2. an agent's request through the HTTPRoute reaches the service
#      behind the connector (the gateway's own admin /healthz, which
#      needs the admin token, so the answer proves the tunnel);
#   3. when cert-manager issues a new SVID, the connector loads it from
#      the remounted Secret without a restart, and traffic still flows.
#
# The pods run the latest released image (TW_IMAGE overrides): the chart
# and the manifests are what is under test. Images and the cert-manager
# manifest are pinned; all were approved for tests only and never ship.
# Needs docker, helm, curl and jq.
set -euo pipefail
cd "$(dirname "$0")/.."

k3s_image='rancher/k3s:v1.37.3-k3s1@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956'
cm_url='https://github.com/cert-manager/cert-manager/releases/download/v1.21.3/cert-manager.yaml'
cm_sha256='c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74'
port="${TW_E2E_PORT:-18080}"
name="tw-k8s-e2e-$$"
ns=tw
work="$(mktemp -d)"

fail() {
  echo "k8s-e2e: $*" >&2
  exit 1
}
cleanup() {
  # TW_E2E_KEEP=1 leaves the cluster running, to look at a failure.
  [[ "${TW_E2E_KEEP:-}" == 1 ]] && { echo "k8s-e2e: kept $name"; return; }
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

k() { docker exec -i "$name" kubectl "$@"; }
kn() { k -n "$ns" "$@"; }

# Runs "$@" until it succeeds, for up to $TRIES seconds (120), then once
# more so a failure shows.
wait_for() {
  for _ in $(seq "${TRIES:-120}"); do "$@" >/dev/null 2>&1 && return; sleep 1; done
  "$@" >/dev/null
}

image="${TW_IMAGE:-}"
if [[ -z "$image" ]]; then
  # The web redirect, not the REST API: unauthenticated API calls share
  # a 60-an-hour limit per runner address and failed main's CI with 403.
  latest="$(curl -fsSI https://github.com/sebastienrousseau/tunnelward/releases/latest |
    tr -d '\r' | sed -n 's|^location: .*/releases/tag/||Ip')"
  [[ -n "$latest" ]] || fail "no latest release found"
  image="ghcr.io/sebastienrousseau/tunnelward:${latest#v}"
fi

# --- k3s, Traefik's Gateway API provider, cert-manager -------------------
cluster() {
  docker run -d --name "$name" --privileged --tmpfs /run --tmpfs /var/run \
    -p "127.0.0.1:$port:80" "$k3s_image" server --disable=metrics-server >/dev/null
  wait_for k get crd gateways.gateway.networking.k8s.io
  k apply -f - >/dev/null <<'EOF'
apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata:
  name: traefik
  namespace: kube-system
spec:
  # Not experimentalChannel: Traefik 3.7 then watches TCPRoute v1alpha2,
  # which Gateway API 1.7 no longer serves, and accepts no Gateway.
  valuesContent: |-
    providers:
      kubernetesGateway:
        enabled: true
    gateway:
      enabled: false
EOF
  traefik_gateway() {
    k -n kube-system get deploy traefik -o json |
      jq -e '.spec.template.spec.containers[0].args | index("--providers.kubernetesgateway")' &&
      k -n kube-system rollout status deploy/traefik --timeout=5s
  }
  TRIES=240 wait_for traefik_gateway
  curl -fsSL -o "$work/cert-manager.yaml" "$cm_url"
  [[ "$(openssl dgst -sha256 -r "$work/cert-manager.yaml" | cut -d' ' -f1)" == "$cm_sha256" ]] ||
    fail "cert-manager.yaml does not match its pinned digest"
  k apply --server-side -f - <"$work/cert-manager.yaml" >/dev/null
  k -n cert-manager wait --for=condition=Available deploy --all --timeout=300s >/dev/null
  echo "k8s-e2e: k3s $(k version -o json | jq -r .serverVersion.gitVersion), Traefik with the Gateway API, cert-manager v1.21.3"
}

# --- Certificates, as manual chapter 4 sets them up ----------------------
certificates() {
  k create namespace "$ns" >/dev/null
  # The webhook can take a moment after it is Available.
  TRIES=60 wait_for k apply -f - <<'EOF'
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: selfsigned
spec:
  selfSigned: {}
EOF
  k apply -f - >/dev/null <<'EOF'
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: spiffe-ca
  namespace: cert-manager
spec:
  isCA: true
  commonName: k8s-e2e SPIFFE CA
  secretName: spiffe-ca
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: selfsigned
    kind: ClusterIssuer
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: spiffe-ca
spec:
  ca:
    secretName: spiffe-ca
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: gateway
  namespace: tw
spec:
  secretName: gateway-tls
  dnsNames: [gateway.test]
  privateKey:
    algorithm: ECDSA
    size: 256
  usages: [digital signature, server auth]
  issuerRef:
    name: spiffe-ca
    kind: ClusterIssuer
EOF
  # Chapter 4's Certificate, as written, in this namespace.
  awk '/^   ```yaml$/ { on = 1; next } on && /^   ```$/ { exit } on { sub(/^   /, ""); print }' \
    docs/manual/04-connectors.md >"$work/connector-certificate.yaml"
  grep -q 'kind: Certificate' "$work/connector-certificate.yaml" ||
    fail "no Certificate in manual chapter 4"
  kn apply -f - <"$work/connector-certificate.yaml" >/dev/null
  kn wait --for=condition=Ready certificate --all --timeout=120s >/dev/null
  kn create secret generic admin --from-literal=token=k8s-e2e >/dev/null
}

# --- The Gateway, the chart, the connector -------------------------------
gateway() {
  kn apply -f - >/dev/null <<'EOF'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge
spec:
  gatewayClassName: traefik
  listeners:
    - name: connectors
      port: 8443
      protocol: TLS
      hostname: gateway.test
      tls:
        mode: Passthrough
      allowedRoutes:
        kinds: [{kind: TLSRoute}]
    - name: agents
      port: 8000
      protocol: HTTP
      hostname: mcp.test
      allowedRoutes:
        kinds: [{kind: HTTPRoute}]
EOF
  helm template tw deploy/helm/tunnelward --namespace "$ns" \
    --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
    --set tls.connectorsSecret=gateway-tls --set admin.tokenSecret.name=admin \
    --set gatewayAPI.connectors.enabled=true \
    --set 'gatewayAPI.connectors.parentRefs[0].name=edge' \
    --set 'gatewayAPI.connectors.parentRefs[0].sectionName=connectors' \
    --set 'gatewayAPI.connectors.hostnames[0]=gateway.test' \
    --set gatewayAPI.agents.enabled=true \
    --set 'gatewayAPI.agents.parentRefs[0].name=edge' \
    --set 'gatewayAPI.agents.parentRefs[0].sectionName=agents' \
    --set 'gatewayAPI.agents.hostnames[0]=mcp.test' >"$work/chart.yaml"
  grep -q '^kind: TLSRoute' "$work/chart.yaml" || fail "the chart rendered no TLSRoute"
  grep -q '^kind: HTTPRoute' "$work/chart.yaml" || fail "the chart rendered no HTTPRoute"
  kn apply -f - <"$work/chart.yaml" >/dev/null
  kn rollout status deploy/tw-tunnelward --timeout=180s >/dev/null
}

connector() {
  kn apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: connector
data:
  connector.toml: |
    [gateway]
    address = "traefik.kube-system.svc.cluster.local:443"
    server_name = "gateway.test"
    ca = "/svid/ca.crt"

    [identity]
    spiffe_id = "spiffe://example.org/ns/prod/sa/payments"
    cert = "/svid/tls.crt"
    key = "/svid/tls.key"
    reload_secs = 2

    [register]
    routes = ["*"]

    [target]
    url = "http://tw-tunnelward-admin.$ns.svc.cluster.local:9090"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: connector
spec:
  selector:
    matchLabels: {app: connector}
  template:
    metadata:
      labels: {app: connector}
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: connector
          image: $image
          args: [connector, --config, /etc/connector/connector.toml]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: config, mountPath: /etc/connector}
            - {name: svid, mountPath: /svid}
      volumes:
        - name: config
          configMap: {name: connector}
        - name: svid
          secret: {secretName: payments-connector-svid}
EOF
  kn rollout status deploy/connector --timeout=180s >/dev/null
}

# The agent's request: through Traefik's HTTP listener, the HTTPRoute,
# the gateway, the connector, to the admin API.
through() {
  [[ "$(curl -fsS -H 'Host: mcp.test' -H 'Authorization: Bearer k8s-e2e' \
    "http://127.0.0.1:$port/healthz")" == ok ]]
}

serial() {
  kn get secret payments-connector-svid -o json | jq -r '.data["tls.crt"]' | base64 -d |
    openssl x509 -noout -serial
}

cluster
certificates
gateway
connector
TRIES=120 wait_for through || {
  kn logs deploy/connector --tail=20 >&2 || true
  kn logs deploy/tw-tunnelward --tail=20 >&2 || true
  fail "no request got through the Gateway"
}
echo "k8s-e2e: the connector registered through the TLSRoute; an agent's request came back through the HTTPRoute"

# --- Renewal: a new SVID from cert-manager, picked up in place -----------
before="$(serial)"
kn delete secret payments-connector-svid >/dev/null
renewed() { [[ "$(serial)" != "$before" ]]; }
TRIES=120 wait_for renewed
# The kubelet remounts the Secret within its sync period (about a minute).
reloaded() { kn logs deploy/connector | grep -q 'certificate reloaded from /svid/tls.crt'; }
TRIES=180 wait_for reloaded || fail "the connector did not load the renewed SVID"
[[ "$(kn get deploy connector -o json | jq '.status.availableReplicas')" == 1 ]] ||
  fail "the connector is not running"
restarts="$(kn get pods -l app=connector -o json | jq '[.items[].status.containerStatuses[].restartCount] | add')"
[[ "$restarts" == 0 ]] || fail "the connector restarted $restarts times"
TRIES=30 wait_for through || fail "no request got through after the renewal"
echo "k8s-e2e: cert-manager issued a new SVID ($before -> $(serial)); the connector loaded it without a restart and traffic still flows"
