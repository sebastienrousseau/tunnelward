// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The connector file, checked by `config check`: a gateway named by DNS,
//! and each refusal of the routes, the identity, enrolment and `[blind]`.

mod common;

use std::path::Path;

use common::procs::connector_file;
use common::{Res, pki_dir, text, tunnelward};

/// `config check` on the connector file in `dir` after `edit`: whether
/// it passed, and what it printed to stderr.
fn check(dir: &Path, edit: impl Fn(String) -> String) -> Res<(bool, String)> {
    let path = connector_file(dir, "127.0.0.1:7443", "http://127.0.0.1:8080", "\"mcp\"")?;
    std::fs::write(&path, edit(std::fs::read_to_string(&path)?))?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    Ok((out.status.success(), text(&out.stderr)))
}

fn address(to: &'static str) -> impl Fn(String) -> String {
    move |t| t.replace("127.0.0.1:7443", to)
}

#[test]
fn a_gateway_may_be_named_by_dns_with_a_port() -> Res<()> {
    let dir = pki_dir("connector-dns")?;
    let (ok, err) = check(&dir, address("gateway.example.org:7443"))?;
    assert!(ok, "{err}");
    let (ok, err) = check(&dir, address("gateway.example.org:https"))?;
    assert!(!ok);
    assert!(
        err.contains("\"gateway.example.org:https\": bad port"),
        "{err}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn routes_and_the_spiffe_id_are_checked() -> Res<()> {
    let dir = pki_dir("connector-register")?;
    let (ok, err) = check(&dir, |t| t.replace("routes = [\"mcp\"]", "routes = []"))?;
    assert!(!ok);
    assert!(
        err.contains("[register] routes: claim at least one route"),
        "{err}"
    );
    let (ok, err) = check(&dir, |t| {
        t.replace(
            "spiffe_id = \"spiffe://example.org/connector\"",
            "spiffe_id = \"connector\"",
        )
    })?;
    assert!(!ok);
    assert!(
        err.contains("[identity] spiffe_id \"connector\" is not a SPIFFE ID"),
        "{err}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

/// The `[identity]` cert and key lines replaced by `with`.
fn identity(with: &'static str) -> impl Fn(String) -> String {
    move |t| t.replace("cert = \"connector.crt\"\nkey = \"connector.key\"\n", with)
}

#[test]
fn enrolment_needs_https_and_one_source_is_needed() -> Res<()> {
    let dir = pki_dir("connector-enrol")?;
    let enrol = |url: &'static str| {
        move |t: String| {
            let t = identity("")(t);
            format!(
                "{t}\n[identity.enrol]\nurl = \"{url}\"\nstate_dir = \"state\"\nca = \"ca.crt\"\n"
            )
        }
    };
    let (ok, err) = check(&dir, enrol("https://gateway.example.org/v1/enrol"))?;
    assert!(ok, "{err}");
    let (ok, err) = check(&dir, enrol("http://gateway.example.org/v1/enrol"))?;
    assert!(!ok);
    assert!(
        err.contains(
            "[identity.enrol] url \"http://gateway.example.org/v1/enrol\": give an https:// URL"
        ),
        "{err}"
    );
    let (ok, err) = check(&dir, identity(""))?;
    assert!(!ok);
    assert!(err.contains("[identity]: give cert and key"), "{err}");
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn blind_mode_needs_an_http_target() -> Res<()> {
    let dir = pki_dir("connector-blind")?;
    let key = dir.join("blind.key");
    let out = tunnelward(&["blind", "keygen", "--out", &key.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let blind = |t: String| format!("{t}\n[blind]\nexperimental = true\nkey = \"blind.key\"\n");
    let (ok, err) = check(&dir, blind)?;
    assert!(ok, "{err}");
    let (ok, err) = check(&dir, |t| {
        blind(t.replace(
            "url = \"http://127.0.0.1:8080\"",
            "stdio = [\"mcp-server\"]",
        ))
    })?;
    assert!(!ok);
    assert!(
        err.contains("[blind]: gateway-blind mode needs an HTTP [target]"),
        "{err}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}
