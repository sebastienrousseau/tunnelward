// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Audit lines as OCSF 1.3.0 events, for a SIEM. A request is an HTTP
//! Activity (class 4002) with the security-control profile's allow or
//! deny; an admin action is an API Activity (class 6003); a connector
//! registration is an Authentication (class 3002) logon. What OCSF has
//! no field for (evidence, mismatches, digests) goes in `unmapped`.
//! Checkpoints and gaps are the chain's own lines and are not events.
//!
//! The export is a view: the chained file stays the record (ADR 0008).

use serde_json::{Value, json};

use crate::{AdminEntry, Entry, RegistrationEntry, RequestEntry, ToolEntry};

/// The OCSF schema version written.
pub const VERSION: &str = "1.3.0";

/// The OCSF event for one audit line, or `None` for a line that is not
/// an entry (a checkpoint, a gap) or does not parse.
#[must_use]
pub fn event(line: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(line).ok()?;
    let number = |name: &str| value.get(name).and_then(Value::as_u64);
    let (seq, time) = number("seq").zip(number("time"))?;
    let entry: Entry = serde_json::from_value(value).ok()?;
    Some(match entry {
        Entry::Request(entry) => request(&entry, seq, time),
        Entry::Admin(entry) => admin(&entry, seq, time),
        Entry::Registration(entry) => registration(&entry, seq, time),
        Entry::Tool(entry) => tool(&entry, seq, time),
    })
}

fn metadata(seq: u64, uid: Option<&str>, profiles: &[&str]) -> Value {
    let mut metadata = json!({
        "version": VERSION,
        "product": {
            "name": "tunnelward",
            "vendor_name": "tunnelward",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "sequence": seq,
        "profiles": profiles,
        "log_name": "audit",
    });
    if let Some(uid) = uid {
        metadata["uid"] = json!(uid);
    }
    metadata
}

/// OCSF's HTTP activity for a method: Connect 1, Delete 2, Get 3, Head 4,
/// Options 5, Post 6, Put 7, Trace 8, else Other 99.
fn http_activity(method: &str) -> u64 {
    let known = [
        "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT", "TRACE",
    ];
    known
        .iter()
        .position(|m| *m == method)
        .map_or(99, |i| i as u64 + 1)
}

fn request(entry: &RequestEntry, seq: u64, time: u64) -> Value {
    let activity = http_activity(&entry.method);
    let refused = entry.decision == "refused";
    let mut url = json!({ "path": entry.path });
    if let Some(host) = &entry.host {
        url["hostname"] = json!(host);
    }
    let mut event = json!({
        "category_uid": 4,
        "class_uid": 4002,
        "activity_id": activity,
        "type_uid": 400_200 + activity,
        "time": time,
        "severity_id": 1,
        "status_id": if entry.status < 400 { 1 } else { 2 },
        "action_id": if refused { 2 } else { 1 },
        "disposition_id": if refused { 2 } else { 1 },
        "duration": entry.elapsed_us / 1000,
        "metadata": metadata(seq, Some(&entry.request_id), &["security_control"]),
        "http_request": {
            "uid": entry.request_id,
            "http_method": entry.method,
            "url": url,
        },
        "http_response": { "code": entry.status, "length": entry.bytes },
        "src_endpoint": { "uid": entry.client },
        "dst_endpoint": { "svc_name": "tunnelward" },
        "unmapped": unmapped(entry),
    });
    if let Some(host) = &entry.host {
        event["dst_endpoint"]["hostname"] = json!(host);
    }
    if let Some(agent) = &entry.user_agent {
        event["http_request"]["user_agent"] = json!(agent);
    }
    if let Some(error) = &entry.error {
        event["status_detail"] = json!(error);
    }
    if let Some(client) = &entry.client_id {
        event["actor"] = json!({ "app_uid": client });
    }
    event
}

/// The entry's fields OCSF has no place for.
fn unmapped(entry: &RequestEntry) -> Value {
    json!({
        "decision": entry.decision,
        "subject": entry.subject,
        "subject_kind": entry.subject_kind,
        "actors": entry.actors,
        "evidence": entry.evidence,
        "provider": entry.provider,
        "mismatches": entry.mismatches,
        "calls": entry.calls,
        "client_cert": entry.client_cert,
        "mcp_session": entry.mcp_session,
        "traceparent": entry.traceparent,
        "request_digest": entry.request_digest,
        "result_digest": entry.result_digest,
        "receipt": entry.receipt,
        "would_deny": entry.would_deny,
        "risk": entry.risk,
        "risk_signals": entry.risk_signals,
        "result_findings": entry.result_findings,
    })
}

fn admin(entry: &AdminEntry, seq: u64, time: u64) -> Value {
    // Update: an admin action changes the gateway's own state.
    let activity = 3;
    let mut event = json!({
        "category_uid": 6,
        "class_uid": 6003,
        "activity_id": activity,
        "type_uid": 600_300 + activity,
        "time": time,
        "severity_id": 1,
        "status_id": 1,
        "metadata": metadata(seq, None, &[]),
        "actor": { "app_name": "tunnelward admin API" },
        "api": { "operation": entry.action },
        "src_endpoint": { "uid": entry.peer },
        "unmapped": { "target": entry.target, "changed": entry.changed },
    });
    if let Some(actor) = &entry.actor {
        event["actor"]["user"] = json!({ "uid": actor });
    }
    event
}

fn registration(entry: &RegistrationEntry, seq: u64, time: u64) -> Value {
    // Logon: the connector proves who it is to serve its routes.
    let activity = 1;
    let accepted = entry.decision == "accepted";
    let mut event = json!({
        "category_uid": 3,
        "class_uid": 3002,
        "activity_id": activity,
        "type_uid": 300_200 + activity,
        "time": time,
        "severity_id": if accepted { 1 } else { 3 },
        "status_id": if accepted { 1 } else { 2 },
        "metadata": metadata(seq, None, &[]),
        // System: a workload, not a person.
        "user": { "uid": entry.certificate, "type_id": 3 },
        "auth_protocol_id": 99,
        "auth_protocol": "mTLS X.509-SVID",
        "is_remote": true,
        "dst_endpoint": { "svc_name": "tunnelward" },
        "unmapped": {
            "decision": entry.decision,
            "spiffe_id": entry.spiffe_id,
            "connector_id": entry.connector_id,
            "routes": entry.routes,
            "domains": entry.domains,
            "attestation": entry.attestation,
            "server": entry.server,
            "server_version": entry.server_version,
            "tools_digest": entry.tools_digest,
        },
    });
    if let Some(peer) = &entry.peer {
        event["src_endpoint"] = json!({ "uid": peer });
    }
    if let Some(error) = &entry.error {
        event["status_detail"] = json!(error);
    }
    if let Some(reason) = &entry.reason {
        event["message"] = json!(reason);
    }
    event
}

fn tool(entry: &ToolEntry, seq: u64, time: u64) -> Value {
    // API activity, Other: a tool may read or change anything.
    let activity = 99;
    let passed = entry.decision == "passed";
    json!({
        "category_uid": 6,
        "class_uid": 6003,
        "activity_id": activity,
        "activity_name": "tools/call",
        "type_uid": 600_300 + activity,
        "time": time,
        "severity_id": if passed { 1 } else { 3 },
        "status_id": if passed { 1 } else { 2 },
        "status_detail": entry.why,
        "metadata": metadata(seq, None, &[]),
        "actor": { "app_name": entry.agent },
        "api": { "operation": entry.tool },
        "src_endpoint": { "svc_name": entry.agent },
        "unmapped": { "decision": entry.decision, "digest": entry.digest },
    })
}

#[cfg(test)]
#[path = "ocsf_tests.rs"]
mod tests;
