// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

/// What `operator` says to `args`, which must not start the loop.
fn said(args: &[&str]) -> String {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    match command(&args) {
        Ok(()) => "ran".to_owned(),
        Err(Outcome::Usage(UsageError(e))) => format!("usage: {e}"),
        Err(Outcome::Failed(e)) => format!("failed: {e}"),
        Err(Outcome::Done) => "done".to_owned(),
    }
}

/// A CA file for `--ca`.
fn ca_file() -> PathBuf {
    let (_, cert) = crate::devcert::self_signed("localhost", None).unwrap();
    let path = std::env::temp_dir().join(format!("tw-operator-ca-{}.crt", std::process::id()));
    std::fs::write(&path, tunnelward_identity::enrol::pem("CERTIFICATE", &cert)).unwrap();
    path
}

#[test]
fn a_server_needs_its_token_and_ca_files() {
    assert_eq!(
        said(&["--server", "https://k8s:6443"]),
        "usage: operator --server needs '--token-file <file>'"
    );
    assert_eq!(
        said(&["--server", "https://k8s:6443", "--token-file", "t"]),
        "usage: operator --server needs '--ca <file>'"
    );
    let ca = ca_file();
    let ca = ca.to_str().unwrap_or_default();
    assert_eq!(
        said(&[
            "--server",
            "http://k8s:6443",
            "--token-file",
            "t",
            "--ca",
            ca
        ]),
        "failed: server http://k8s:6443/: give https://host:port"
    );
}

#[test]
fn outside_a_pod_the_cluster_and_namespace_must_be_given() {
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
        return; // inside a pod, where both are found
    }
    assert_eq!(
        said(&[]),
        "failed: KUBERNETES_SERVICE_HOST is not set: not in a pod? give --server"
    );
    let ca = ca_file();
    let ca = ca.to_str().unwrap_or_default();
    let error = said(&[
        "--server",
        "https://k8s:6443",
        "--token-file",
        "t",
        "--ca",
        ca,
    ]);
    assert!(
        error.starts_with("failed: /var/run/secrets/kubernetes.io/serviceaccount/namespace: "),
        "{error}"
    );
    assert!(error.ends_with("; give --namespace"), "{error}");
}

#[test]
fn an_unknown_flag_is_a_usage_error() {
    assert!(said(&["--watch", "all"]).starts_with("usage: "));
}
