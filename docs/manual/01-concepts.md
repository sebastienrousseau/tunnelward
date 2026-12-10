<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Tunnelward concepts: gateway, connector and routes -->
<!-- description: How Tunnelward fits together: the gateway and its listeners, connectors that dial out, the connection, identity, routes, leases and MCP awareness. -->

# 1. Concepts

**Gateway.** The one public part. It has an *ingress* listener, where
agents send requests, and a *connector* listener, where connectors dial
in. It decides who may call what, writes the audit log, and passes each
admitted request to a connector.

**Connector.** A small process next to the service it fronts (the
*target*). It dials out to the gateway, so the service needs no inbound
port, and serves the requests that come back over that connection. The
target is an HTTP service on loopback or a Unix socket, or an MCP server
over stdio that the connector starts for each session.

**The connection.** The connector opens TLS 1.3 to the gateway with its
own certificate (mutual TLS), sends one *register* frame saying which
routes and domains it serves, and on acceptance both sides switch the
same connection to HTTP/2 with the roles reversed: the gateway sends
requests, the connector answers (ADR 0001). Key exchange is hybrid
post-quantum, X25519MLKEM768, on this hop and on agents' connections.

**Identity.** A connector's certificate is an X.509-SVID: it carries a
SPIFFE ID such as `spiffe://example.org/ns/prod/sa/payments`. The
gateway reads the ID from the certificate it verified, and refuses a
register frame naming any other. SVIDs come from SPIRE (the Workload
API), from files, or from the gateway's own enrolment CA.

**Routes.** A route is a path prefix such as `mcp/payments`; it serves
`/mcp/payments` and everything under it, on whole path segments. The
longest matching route wins, and `*` is the catch-all. A connector may
also claim domains, so the request's host chooses too. A route belongs
to the identity that holds it, or to the identities the gateway's file
names as its owners: another identity's claim is refused.

**Several connectors per route.** Connectors with the same routes share
the traffic; each connection takes up to its `capacity` requests at a
time, and requests wait a short while, in arrival order, when all are
busy. When the last connector leaves, its routes are kept for a while,
so requests get 503 (try again) rather than 404 (no such route).

**MCP awareness.** The gateway reads MCP's JSON-RPC envelope: which
method, which tool. That is what per-tool policy, approval, the audit
log's tool names and the risk score work on. The connector can also
pin its MCP server's tool list and refuse a changed one (ADR 0017).

**Leases.** An accepted connection holds a lease (an hour by default).
When it ends, the gateway drains the connection and the connector
dials again, presenting its current certificate: this is how renewed
SVIDs and revocations take effect (ADR 0005).
