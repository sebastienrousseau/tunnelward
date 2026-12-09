// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The console's page bodies, as escaped HTML.

use std::fmt::Write;
use std::path::Path;

use serde_json::Value;
use tunnelward_audit::Entry;
use tunnelward_audit::search::{Found, Hit};

use super::html::{encode, escape, field};
use crate::admin::{Connection, Inventory};
use crate::siem::rfc3339;

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn state(c: &Connection) -> &'static str {
    match (c.draining, c.dark) {
        (true, _) => "draining",
        (false, true) => "dark",
        (false, false) => "serving",
    }
}

fn connection_row(c: &Connection) -> String {
    format!(
        "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td>\
         <td class=\"num\">{} / {}</td><td>{}</td><td>{}</td></tr>",
        escape(&c.connector),
        escape(c.peer.as_deref().unwrap_or("unknown")),
        escape(&c.routes.join(", ")),
        escape(&c.domains.join(", ")),
        c.in_flight,
        c.capacity,
        state(c),
        escape(c.tls.key_exchange.as_deref().unwrap_or("unknown")),
    )
}

fn connections(inventory: &Inventory) -> String {
    let rows: Vec<&Connection> = inventory.detail.iter().flatten().collect();
    if rows.is_empty() {
        return "<p>No connector is connected.</p>".to_owned();
    }
    let body: String = rows.into_iter().map(connection_row).collect();
    format!(
        "<div class=\"scroll\" role=\"region\" aria-label=\"Connectors\" tabindex=\"0\"><table><caption>{} connections from {} connectors, claiming {} routes</caption>\
         <thead><tr><th scope=\"col\">Connector</th><th scope=\"col\">Peer</th>\
         <th scope=\"col\">Routes</th><th scope=\"col\">Domains</th>\
         <th scope=\"col\">In flight / capacity</th><th scope=\"col\">State</th>\
         <th scope=\"col\">Key exchange</th></tr></thead><tbody>{body}</tbody></table></div>",
        inventory.connections, inventory.connectors, inventory.routes
    )
}

fn dark(labels: &[String]) -> String {
    if labels.is_empty() {
        return "<p>Nothing is dark.</p>".to_owned();
    }
    let items = labels.iter().fold(String::new(), |mut out, l| {
        let _infallible = write!(out, "<li><code>{}</code></li>", escape(l));
        out
    });
    format!("<ul>{items}</ul>")
}

fn audit_summary(log: Option<(&std::path::PathBuf, usize)>) -> String {
    match log {
        None => {
            "<p>This gateway keeps no audit log (<code>[audit]</code> is not set).</p>".to_owned()
        }
        Some((path, keys)) => format!(
            "<dl><dt>File</dt><dd><code>{}</code></dd><dt>Signing keys it needs</dt><dd>{keys}</dd></dl>\
             <p><a href=\"/console/audit\">Search the audit log</a></p>",
            escape(&path.display().to_string())
        ),
    }
}

/// The overview: readiness, connections, dark targets and the log.
pub(super) fn overview(
    inventory: &Inventory,
    ready: bool,
    dark_labels: &[String],
    log: Option<(&std::path::PathBuf, usize)>,
) -> String {
    format!(
        "<h2>Status</h2><dl><dt>Ready for connectors</dt><dd>{}</dd>\
         <dt>Requests in flight</dt><dd>{}</dd><dt>Waiting for a slot</dt><dd>{}</dd>\
         <dt>Connections draining</dt><dd>{}</dd></dl>\
         <h2>Connectors</h2>{}<h2>Dark targets</h2>{}<h2>Audit log</h2>{}",
        yes(ready),
        inventory.in_flight,
        inventory.waiting,
        inventory.draining,
        connections(inventory),
        dark(dark_labels),
        audit_summary(log)
    )
}

fn input(query: &str, name: &str, label: &str, kind: &str, hint: Option<&str>) -> String {
    let value = field(query, name).ok().flatten().unwrap_or_default();
    let (described, hint) = hint.map_or((String::new(), String::new()), |h| {
        (
            format!(" aria-describedby=\"{name}-hint\""),
            format!(
                "<span class=\"hint\" id=\"{name}-hint\">{}</span>",
                escape(h)
            ),
        )
    });
    format!(
        "<div><label for=\"{name}\">{label}</label><input id=\"{name}\" name=\"{name}\" \
         type=\"{kind}\" value=\"{}\"{described}>{hint}</div>",
        escape(&value)
    )
}

fn decision(query: &str) -> String {
    let chosen = field(query, "decision").ok().flatten().unwrap_or_default();
    let options =
        ["", "forwarded", "refused", "answered"]
            .iter()
            .fold(String::new(), |mut out, d| {
                let mark = if *d == chosen { " selected" } else { "" };
                let name = if d.is_empty() { "Any" } else { d };
                let _infallible = write!(out, "<option value=\"{d}\"{mark}>{name}</option>");
                out
            });
    format!(
        "<div><label for=\"decision\">Decision</label><select id=\"decision\" name=\"decision\">{options}</select></div>"
    )
}

/// The search form, filled in with `query`.
pub(super) fn form(query: &str) -> String {
    let time = Some("RFC 3339, such as 2026-12-01T00:00:00Z");
    [
        "<form method=\"get\" action=\"/console/audit\" role=\"search\" aria-label=\"Search the audit log\">".to_owned(),
        input(query, "request", "Request id", "text", None),
        decision(query),
        input(query, "tool", "Tool", "text", None),
        input(query, "finding", "Result finding", "text", Some("A kind, such as instructions")),
        input(query, "client", "OAuth client", "text", None),
        input(query, "path", "Path prefix", "text", None),
        input(query, "error", "Error id", "text", Some("An id from docs/errors.md")),
        input(query, "min_risk", "Lowest risk", "number", Some("0 to 100")),
        input(query, "since", "From", "text", time),
        input(query, "until", "Before", "text", time),
        input(query, "limit", "Show at most", "number", Some("50 by default, 1000 at most")),
        "<button type=\"submit\">Search</button></form>".to_owned(),
    ]
    .concat()
}

/// The tools a request's calls named.
fn tools(entry: &tunnelward_audit::RequestEntry) -> String {
    let names: Vec<&str> = entry
        .calls
        .iter()
        .filter_map(|c| c.tool.as_deref())
        .collect();
    names.join(", ")
}

fn signed(hit: &Hit) -> &'static str {
    if hit.signed {
        "signed"
    } else {
        "not yet signed"
    }
}

fn hit_row(hit: &Hit) -> String {
    let time = rfc3339(hit.time);
    let Entry::Request(r) = &hit.entry else {
        let kind = serde_json::to_value(&hit.entry)
            .ok()
            .and_then(|v| v["kind"].as_str().map(str::to_owned))
            .unwrap_or_default();
        return format!(
            "<tr><td>{time}</td><td>{}</td><td></td><td></td><td></td><td></td><td></td><td></td><td>{}</td></tr>",
            escape(&kind),
            signed(hit)
        );
    };
    format!(
        "<tr><td>{time}</td><td>request</td><td><a href=\"/console/request?id={}\">{}</a></td>\
         <td>{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td></tr>",
        encode(&r.request_id),
        escape(&r.request_id),
        escape(&r.decision),
        r.status,
        escape(&tools(r)),
        escape(r.client_id.as_deref().unwrap_or("")),
        r.risk.map(|n| n.to_string()).unwrap_or_default(),
        signed(hit)
    )
}

/// The table of hits, or why there is none.
pub(super) fn results(found: &Found) -> String {
    let through = found
        .report
        .signed_through
        .map_or_else(|| "nothing yet".to_owned(), |s| format!("seq {s}"));
    let summary = format!(
        "{} matched, newest {} shown. The log verifies; checkpoints sign it through {through}.",
        found.matched,
        found.hits.len()
    );
    if found.hits.is_empty() {
        return format!("<h2>Results</h2><p>{summary}</p><p>No entry matches.</p>");
    }
    let rows: String = found.hits.iter().map(hit_row).collect();
    format!(
        "<h2>Results</h2><div class=\"scroll\" role=\"region\" aria-label=\"Results\" tabindex=\"0\"><table><caption>{summary}</caption><thead><tr>\
         <th scope=\"col\">Time (UTC)</th><th scope=\"col\">Kind</th><th scope=\"col\">Request</th>\
         <th scope=\"col\">Decision</th><th scope=\"col\">Status</th><th scope=\"col\">Tools</th>\
         <th scope=\"col\">OAuth client</th><th scope=\"col\">Risk</th><th scope=\"col\">Signed</th>\
         </tr></thead><tbody>{rows}</tbody></table></div>"
    )
}

fn value_cell(value: &Value) -> String {
    match value {
        Value::String(s) => format!("<code>{}</code>", escape(s)),
        Value::Number(_) | Value::Bool(_) | Value::Null => escape(&value.to_string()),
        _ => format!(
            "<pre><code>{}</code></pre>",
            escape(&serde_json::to_string_pretty(value).unwrap_or_default())
        ),
    }
}

/// One request's fields and its dispute bundle.
pub(super) fn detail(hit: &Hit) -> String {
    let mut out = format!(
        "<dl><dt>Line</dt><dd>seq {}</dd><dt>Time (UTC)</dt><dd>{}</dd><dt>Signed</dt><dd>{}</dd>",
        hit.seq,
        rfc3339(hit.time),
        signed(hit)
    );
    if let Ok(Value::Object(fields)) = serde_json::to_value(&hit.entry) {
        for (name, value) in &fields {
            let _infallible = write!(
                out,
                "<dt>{}</dt><dd>{}</dd>",
                escape(name),
                value_cell(value)
            );
        }
    }
    out.push_str("</dl><h2>Dispute bundle</h2>");
    if let (Entry::Request(r), true) = (&hit.entry, hit.signed) {
        let _infallible = write!(
            out,
            "<p><a href=\"/console/dispute?id={}\" download>Download the dispute bundle</a> \
             (<code>tunnelward-dispute/1</code>): this entry and the signed lines after it, which \
             <code>tunnelward audit dispute verify</code> checks offline with the gateway's public key.</p>",
            encode(&r.request_id)
        );
    } else {
        out.push_str(
            "<p>No checkpoint signs this entry yet; the bundle is ready after the next one.</p>",
        );
    }
    out
}

/// `id` cut to the characters a file name can carry anywhere.
pub(super) fn file_name(id: &str) -> String {
    let name: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
        .take(64)
        .collect();
    if name.is_empty() || Path::new(&name).file_name().is_none() {
        "request".to_owned()
    } else {
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_keep_safe_characters_only() {
        assert_eq!(file_name("R-1_a.b"), "R-1_a.b");
        assert_eq!(file_name("../../etc/passwd\"x"), "....etcpasswdx");
        assert_eq!(file_name(".."), "request");
        assert_eq!(file_name("\"\r\n"), "request");
    }

    #[test]
    fn the_form_keeps_what_was_asked_escaped() {
        let form = form("tool=%3Cscript%3E&decision=refused");
        assert!(form.contains("value=\"&lt;script&gt;\""), "{form}");
        assert!(!form.contains("<script>"));
        assert!(form.contains("<option value=\"refused\" selected>"));
        let fields = form.matches("<input ").count() + form.matches("<select ").count();
        assert_eq!(
            form.matches("<label for=").count(),
            fields,
            "every field has a label"
        );
    }
}
