// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The gateway file's optional sections, checked by `config check`:
//! `[agents]`, `[providers]` and `[[providers.signers]]`.

mod common;

use std::path::Path;

use common::{Res, pki_dir, text, tunnelward, write_config};

#[test]
fn agent_auth_checks_ok_or_lists_its_problems() -> Res<()> {
    let dir = pki_dir("agents")?;
    std::fs::write(dir.join("keys.json"), r#"{"keys":[]}"#)?;
    let good = "[agents]\nresource = \"https://mcp.example.org\"\nscopes = [\"mcp\"]\n\
                [[agents.issuers]]\nissuer = \"https://as.example.org\"\njwks = \"keys.json\"\n";
    let path = write_config(&dir, good)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bad = "[agents]\nresource = \"mcp.example.org\"\n\
               [[agents.issuers]]\nissuer = \"https://a\"\n\
               [[agents.issuers]]\nissuer = \"https://b\"\njwks = \"keys.json\"\n\
               jwks_uri = \"https://b/jwks\"\n\
               [[agents.issuers]]\nissuer = \"https://c\"\njwks_uri = \"http://c/jwks\"\n";
    let path = write_config(&dir, bad)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    let errors = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    for expected in [
        "[agents] resource \"mcp.example.org\": give the https:// URL agents use",
        "issuer \"https://a\": give jwks_uri or jwks",
        "issuer \"https://b\": give jwks_uri or jwks, not both",
        "issuer \"https://c\": jwks_uri",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn an_issuers_client_marker_checks_ok_or_is_a_problem() -> Res<()> {
    let dir = pki_dir("agents-marker")?;
    std::fs::write(dir.join("keys.json"), r#"{"keys":[]}"#)?;
    let section = |marker: &str| {
        format!(
            "[agents]\nresource = \"https://mcp.example.org\"\n\
             [[agents.issuers]]\nissuer = \"https://as.example.org\"\njwks = \"keys.json\"\n\
             client_claim = {marker}\n"
        )
    };
    let good = write_config(
        &dir,
        &section(r#"{ name = "token_use", value = "client" }"#),
    )?;
    let out = tunnelward(&["config", "check", &good.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bad = write_config(&dir, &section(r#"{ name = "", value = "client" }"#))?;
    let out = tunnelward(&["config", "check", &bad.to_string_lossy()])?;
    let errors = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{errors}");
    assert!(
        errors.contains("issuer \"https://as.example.org\": client_claim: give a name and a value"),
        "{errors}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_signed_provider_snapshot_checks_ok_and_a_tampered_one_does_not() -> Res<()> {
    let dir = pki_dir("providers")?;
    let key = dir.join("signing.key");
    keygen(&key)?;
    let snapshot = dir.join("providers.json");
    write_snapshot(&snapshot, "192.0.2.0/24")?;
    let signed = tunnelward(&[
        "providers",
        "sign",
        "--key",
        &key.to_string_lossy(),
        &snapshot.to_string_lossy(),
    ])?;
    assert!(signed.status.success(), "{}", text(&signed.stderr));
    let section = "[providers]\nsnapshot = \"providers.json\"\nkey_files = [\"signing.key.pub\"]\n";
    let path = write_config(&dir, section)?;
    let ok = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(ok.status.success(), "{}", text(&ok.stderr));
    write_snapshot(&snapshot, "0.0.0.0/0")?;
    let tampered = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(!tampered.status.success());
    let errors = text(&tampered.stderr);
    assert!(errors.contains("no trusted key signed"), "{errors}");
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn web_bot_auth_signers_check_ok_or_list_their_problems() -> Res<()> {
    let dir = pki_dir("signers")?;
    let good = "[providers]\non_invalid = \"downgrade\"\nca = \"ca.crt\"\n\
                [[providers.signers]]\nsignature_agent = \"https://chatgpt.com\"\n\
                provider = \"openai\"\nagent = \"chatgpt-agent\"\n";
    let path = write_config(&dir, good)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bad = "[providers]\non_invalid = \"ignore\"\nca = \"ca.crt\"\n\
               [[providers.signers]]\nsignature_agent = \"http://agent.test\"\n\
               provider = \"x\"\nagent = \"y\"\n";
    let path = write_config(&dir, bad)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    let errors = text(&out.stderr);
    for expected in [
        "on_invalid \"ignore\": give reject or downgrade",
        "signature_agent \"http://agent.test\"",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_route_may_set_its_own_on_invalid() -> Res<()> {
    let dir = pki_dir("signer-routes")?;
    let signers = "[[providers.signers]]\nsignature_agent = \"https://chatgpt.com\"\n\
                   provider = \"openai\"\nagent = \"chatgpt-agent\"\n";
    let good = format!(
        "[providers]\non_invalid = \"downgrade\"\nca = \"ca.crt\"\n{signers}\
         [[providers.routes]]\nroute = \"mcp/payments\"\non_invalid = \"reject\"\n"
    );
    let path = write_config(&dir, &good)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bad = format!(
        "[providers]\nca = \"ca.crt\"\n{signers}\
         [[providers.routes]]\nroute = \"mcp\"\non_invalid = \"ignore\"\n\
         [[providers.routes]]\nroute = \"docs\"\non_invalid = \"reject\"\n\
         [[providers.routes]]\nroute = \"docs\"\non_invalid = \"downgrade\"\n"
    );
    let path = write_config(&dir, &bad)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert_eq!(out.status.code(), Some(1));
    let errors = text(&out.stderr);
    for expected in [
        "[[providers.routes]] \"mcp\": on_invalid \"ignore\": give reject or downgrade",
        "[[providers.routes]] \"docs\" is listed twice",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    let alone = "[providers]\n[[providers.routes]]\nroute = \"mcp\"\non_invalid = \"reject\"\n";
    let path = write_config(&dir, alone)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    let errors = text(&out.stderr);
    assert!(
        errors.contains("[[providers.routes]] needs [[providers.signers]]"),
        "{errors}"
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

/// `tunnelward providers keygen` into `key`, checking it wrote a
/// composite public key beside it and that a second run refuses to
/// overwrite either file.
fn keygen(key: &Path) -> Res<()> {
    let out = tunnelward(&["providers", "keygen", "--out", &key.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let public = std::fs::read_to_string(key.with_extension("key.pub"))?;
    assert_eq!(public.trim().len(), 2 * 1984, "a hex composite public key");
    let again = tunnelward(&["providers", "keygen", "--out", &key.to_string_lossy()])?;
    assert!(!again.status.success(), "keygen never overwrites a key");
    Ok(())
}

fn write_snapshot(path: &Path, range: &str) -> Res<()> {
    let json = format!(
        r#"{{"version":1,"providers":[{{"provider":"test","agent":"a","ranges":["{range}"]}}]}}"#
    );
    Ok(std::fs::write(path, json)?)
}

#[test]
fn agent_path_rules_check_ok_or_list_their_problems() -> Res<()> {
    let dir = pki_dir("agent-paths")?;
    std::fs::write(dir.join("keys.json"), r#"{"keys":[]}"#)?;
    let base = "[agents]\nresource = \"https://mcp.example.org\"\ndpop_window_secs = 30\n\
                [[agents.issuers]]\nissuer = \"https://as.example.org\"\njwks = \"keys.json\"\n";
    let good = format!(
        "{base}[[agents.paths]]\npath = \"/mcp/pay\"\nsender_constrained = true\nsingle_use = true\n"
    );
    let path = write_config(&dir, &good)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bad = format!(
        "{base}[[agents.paths]]\npath = \"mcp\"\nsingle_use = true\n\
         [[agents.paths]]\npath = \"/x\"\n\
         [[agents.paths]]\npath = \"/x/\"\nsingle_use = true\n"
    );
    let path = write_config(&dir, &bad)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    let errors = text(&out.stderr);
    for expected in [
        "path \"mcp\": start it with /",
        "path \"/x\": demands nothing",
        "path \"/x/\" is listed twice",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn client_certificates_need_ingress_tls() -> Res<()> {
    let dir = pki_dir("client-certs")?;
    let without = write_config(&dir, "[ingress]\nclient_certificates = true\n")?;
    let out = tunnelward(&["config", "check", &without.to_string_lossy()])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("client_certificates: needs the ingress cert and key"));
    let with = write_config(
        &dir,
        "[ingress]\ncert = \"gateway.crt\"\nkey = \"gateway.key\"\nclient_certificates = true\n",
    )?;
    let out = tunnelward(&["config", "check", &with.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    Ok(std::fs::remove_dir_all(dir)?)
}

/// `[approval]` (FR-17) with `body`'s keys, after `[agents]` when asked.
fn approval(dir: &Path, agents: bool, body: &str) -> Res<(Option<i32>, String)> {
    let agents = if agents {
        "[agents]\nresource = \"https://mcp.example.org\"\n\
         [[agents.issuers]]\nissuer = \"https://as.example.org\"\njwks = \"keys.json\"\n"
    } else {
        ""
    };
    let path = write_config(dir, &format!("{agents}[approval]\n{body}"))?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    Ok((out.status.code(), text(&out.stderr)))
}

#[test]
fn approval_checks_ok_or_lists_its_problems() -> Res<()> {
    let dir = pki_dir("approval")?;
    std::fs::write(dir.join("keys.json"), r#"{"keys":[]}"#)?;
    let good = "public_url = \"https://mcp.example.org\"\nissuer = \"https://login.example.org\"\n\
                authorization_endpoint = \"https://login.example.org/authorize\"\n\
                token_endpoint = \"https://login.example.org/token\"\njwks = \"keys.json\"\n\
                client_id = \"tunnelward-approvals\"\nca = \"ca.crt\"\n\
                approver_groups = [\"tw-approvers\"]\n";
    let (code, errors) = approval(&dir, true, good)?;
    assert_eq!(code, Some(0), "{errors}");
    let bad =
        good.replace(
            "https://login.example.org/token",
            "http://login.example.org/token",
        )
        .replace(
            "jwks = \"keys.json\"",
            "jwks = \"keys.json\"\njwks_uri = \"https://x/keys\"",
        ) + "client_secret_env = \"TW_TEST_NO_SUCH_VARIABLE\"\n";
    let (code, errors) = approval(&dir, false, &bad)?;
    assert_eq!(code, Some(1));
    for expected in [
        "[approval] needs [agents]",
        "[approval] token_endpoint \"http://login.example.org/token\": give an https:// URL",
        "[approval] client_secret_env: TW_TEST_NO_SUCH_VARIABLE is not set",
        "[approval] give jwks_uri or jwks, not both",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn console_searches_must_be_at_least_one() -> Res<()> {
    let dir = pki_dir("console-searches")?;
    let path = write_config(&dir, "[admin]\nconsole_searches = 4\n")?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let path = write_config(&dir, "[admin]\nconsole_searches = 0\n")?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("[admin] console_searches: at least 1"));
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn unique_tool_names_is_a_boolean() -> Res<()> {
    let dir = pki_dir("unique-tools")?;
    let off = write_config(&dir, "[connectors]\nunique_tool_names = false\n")?;
    let out = tunnelward(&["config", "check", &off.to_string_lossy()])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let wrong = write_config(&dir, "[connectors]\nunique_tool_names = \"no\"\n")?;
    let out = tunnelward(&["config", "check", &wrong.to_string_lossy()])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("unique_tool_names"),
        "{}",
        text(&out.stderr)
    );
    Ok(std::fs::remove_dir_all(dir)?)
}

#[test]
fn a_control_section_lists_its_problems() -> Res<()> {
    let dir = pki_dir("control-section")?;
    std::fs::write(dir.join("bundle.key.pub"), "abcd\n")?;
    let bad = "[control]\nurl = \"http://control.example.org/v1/bundle\"\nca = \"ca.crt\"\n\
               cert = \"missing.crt\"\nkey = \"missing.key\"\npublic_key = \"bundle.key.pub\"\n";
    let path = write_config(&dir, bad)?;
    let out = tunnelward(&["config", "check", &path.to_string_lossy()])?;
    assert_eq!(out.status.code(), Some(1));
    let errors = text(&out.stderr);
    for expected in [
        "[control] url \"http://control.example.org/v1/bundle\": give the https:// URL",
        "[control]: ",
        "bundle.key.pub: not a composite public key",
    ] {
        assert!(
            errors.contains(expected),
            "{expected} missing from: {errors}"
        );
    }
    assert!(errors.contains("missing.key"), "{errors}");
    Ok(std::fs::remove_dir_all(dir)?)
}
