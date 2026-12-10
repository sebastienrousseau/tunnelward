// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The `tunnelward` command-line tool.

#[macro_use]
mod say;
mod agents;
mod answers;
mod approval;
mod args;
mod attest;
mod audit;
mod audit_cmd;
mod backend;
mod blind;
mod completions;
mod config;
mod conformance;
mod connector;
mod control;
mod credential;
mod crypto;
mod describe;
mod dev;
mod devcert;
mod doctor;
mod enrol;
mod enrolled;
mod export;
mod gateway;
mod limits;
mod man;
mod observe;
mod operator;
mod policy;
mod providers;
mod serve;
mod signal;
mod signers;
mod state;
mod svid;
#[cfg(test)]
mod testing;
mod tools;
mod vault;

use std::env;
use std::path::Path;
use std::process::ExitCode;

use args::{Args, UsageError};

const USAGE: &str = "\
Usage: tunnelward <COMMAND> [OPTIONS]

Tunnelward lets a service behind a firewall dial out to a gateway, prove
what it is, and serve AI agents with no inbound port.

Commands:
  dev (--to <http://host:port> | -- <stdio server> [args]) [--listen <addr>]
      [--route <route>] [--admin <addr>] [--audit <key>]
                 Run a gateway and a connector in front of a local service,
                 or of a stdio MCP server it starts (flags go before --).
                 Defaults: --listen 127.0.0.1:8000, --route * (every request).
                 --audit logs to audit.jsonl beside <key>, with receipts
  gateway --config <file>
                 Run a gateway from its TOML configuration file
  connector --config <file>
                 Run a connector in front of a local service, from its TOML file
  config check <file>
                 Check a gateway's or a connector's file and list every problem
  doctor [--config <file>]
                 Check this machine and, given a file, its configuration
  operator [--namespace <ns>] [--server <url> --token-file <f> --ca <f>]
                 Keep TunnelwardGateway resources running in Kubernetes
                 (alpha; in a pod it uses its service account)
  blind keygen --out <file>
                 Make a connector's gateway-blind key (experimental); the
                 public key agents seal to goes to <file>.pub
  crypto report --admin <addr>
                 List each connector connection's TLS version, key exchange,
                 cipher suite and key, from a gateway's admin API
                 (token from TUNNELWARD_ADMIN_TOKEN)
  providers keygen --out <file>
                 Make a composite ML-DSA-65 + Ed25519 key for signing
                 provider snapshots; its public key goes to <file>.pub
  providers build --out <file> [--version <n>]
                 Fetch providers' published egress ranges into a snapshot
  providers sign --key <file> <snapshot>
                 Sign a snapshot; writes <snapshot>.sig
  enrol ca --cert <file> --key <file> [--name <cn>] [--days <n>]
                 Make the CA a gateway issues connector SVIDs from
                 Defaults: --name \"Tunnelward enrolment CA\", --days 3650
  enrol token --config <gateway file> --spiffe-id <id> [--ttl-secs <n>]
                 Print a one-time token that enrols <id> (default 3600 s)
  enrol revoke --config <gateway file> --spiffe-id <id>
                 Stop <id>'s renewals; its SVID lapses when it expires
  policy test --policy <file> <cases>
                 Run the calls in <cases> against a tool policy; fail on
                 any decision that is not the one expected
  audit keygen --out <file>
                 Make the audit log's signing key (public key to <file>.pub)
                 and pseudonym key (<file>.pseudonym)
  audit verify --key <file.pub>[,<file.pub>...] <log>
                 Check an audit log offline: chain, order and checkpoints
                 signed by any of the keys
  audit export <log>
                 Write the log's entries as OCSF 1.3.0 events (JSON Lines)
  audit search --key <file.pub>[,...] [--request <id>] [--decision <d>]
      [--tool <name>] [--finding <kind>] [--client <id>] [--path <prefix>] [--error <id>]
      [--min-risk <n>] [--since <time>] [--until <time>] [--limit <n>] <log>
                 Verify a log, then print its newest matching entries as
                 JSON Lines (times RFC 3339; --limit 100 by default, 1000 most)
  audit dispute --key <file.pub>[,...] --request <id> [--receipt <r | file | ->]
      --out <file> <log>
                 Write the bundle that proves one request's entry offline
  audit dispute verify --key <file.pub>[,...] <bundle>
                 Check a dispute bundle and print the entry it proves
  receipt verify --key <file.pub> <receipt | file | ->
                 Check a tw-receipt offline and print what it says
  answer keygen --out <file>
                 Make a connector's answer key (public key to <file>.pub)
  answer verify --key <file.pub> --request <file> --answer <file> <token | file | ->
                 Check a tw-answer against the bodies sent and received
  attest verify (--key <file.pub>[,<file.pub>...] | --config <gateway file>
      --route <route>) <bundle>
                 Check a passmcp attestation offline and print its digest:
                 its signature by any of the keys, or the gateway's
                 admission decision for <route>
  tools check <file | -> [--max-bytes <n>]
                 Run the connector's tool checks (ADR 0019) on a saved
                 tools/list: print each finding and what the default checks
                 do with it; fail if any refuses. Default --max-bytes 16 MiB
  tools check-results <file | -> [--max-bytes <n>]
                 Run the connector's result checks (ADR 0020) on saved
                 tools/call answers: print each finding; fail if any result
                 would be withheld
  conformance --gateway <host:port> --server-name <name> --ca <file>
      --cert <file> --key <file> [--route <route>] [--timeout-secs <n>]
      [--format text|json]
                 Run conformance kit 1.0 against a gateway as the connector
                 in <cert>; fail unless every check passes (the checks and
                 the JSON report: docs/conformance.md)
  control --config <file>
                 Run the control plane: operators publish tool policies with
                 OIDC tokens, gateways with [control] pull them signed
  control keygen --out <file>
                 Make the key that signs policy bundles; gateways trust
                 <file>.pub
  man
                 Print this manual page, as roff (`man -l -` reads it)
  completions <bash|zsh|fish|powershell>
                 Print a completion script for the shell

Options:
  -h, --help     Print this help
  -V, --version  Print the version

Errors are explained at https://github.com/sebastienrousseau/tunnelward/blob/main/docs/errors.md
";

/// Exit code for a usage error, as sysexits and most CLIs use it.
const USAGE_ERROR: u8 = 2;

/// What a command ended with.
enum Outcome {
    Done,
    Failed(String),
    Usage(UsageError),
}

impl From<UsageError> for Outcome {
    fn from(e: UsageError) -> Self {
        Self::Usage(e)
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Outcome> {
    tokio::runtime::Runtime::new().map_err(|e| Outcome::Failed(format!("cannot start: {e}")))
}

fn dev(args: &[String]) -> Result<(), Outcome> {
    let request = dev::Dev::parse(args)?;
    runtime()?
        .block_on(dev::run(request))
        .map_err(|e| Outcome::Failed(e.to_string()))
}

fn gateway(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["config"])?;
    let path = args
        .get("config")
        .ok_or_else(|| UsageError("gateway needs '--config <file>'".into()))?;
    runtime()?
        .block_on(gateway::run(Path::new(path)))
        .map_err(Outcome::Failed)
}

fn connector(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["config"])?;
    let path = args
        .get("config")
        .ok_or_else(|| UsageError("connector needs '--config <file>'".into()))?;
    runtime()?
        .block_on(connector::run(Path::new(path)))
        .map_err(Outcome::Failed)
}

/// Checks a connector's file (one with `[target]`) or a gateway's.
fn check_file(path: &Path) -> Result<(), Outcome> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Outcome::Failed(format!("{}: {e}", path.display())))?;
    let problems = if connector::is_connector_file(&text) {
        let file = connector::load(path).map_err(Outcome::Failed)?;
        connector::check(path, &file).err()
    } else {
        let file = config::load(path).map_err(Outcome::Failed)?;
        config::check(path, file).err()
    };
    match problems {
        None => Ok(()),
        Some(problems) => Err(Outcome::Failed(problems.join("\n"))),
    }
}

fn config_check(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &[])?;
    let [command, path] = args.positional.as_slice() else {
        return Err(UsageError("usage: tunnelward config check <file>".into()).into());
    };
    if command != "check" {
        return Err(UsageError(format!("unknown config command '{command}'")).into());
    }
    let path = Path::new(path);
    check_file(path)?;
    say!("{}: ok", path.display());
    Ok(())
}

fn doctor(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["config"])?;
    let findings = doctor::run(args.get("config").map(Path::new));
    for f in &findings {
        say!("{} {}", if f.ok { "ok  " } else { "FAIL" }, f.what);
    }
    let failed = findings.iter().filter(|f| !f.ok).count();
    if failed == 0 {
        Ok(())
    } else {
        Err(Outcome::Failed(format!("{failed} check(s) failed")))
    }
}

fn providers(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["out", "version", "key"])?;
    match args.positional.as_slice() {
        [command] if command == "keygen" => providers_keygen(&args),
        [command] if command == "build" => providers_build(&args),
        [command, snapshot] if command == "sign" => providers_sign(&args, snapshot),
        _ => Err(providers_usage().into()),
    }
}

fn providers_usage() -> UsageError {
    UsageError("usage: tunnelward providers keygen|build|sign (see --help)".into())
}

fn providers_keygen(args: &Args) -> Result<(), Outcome> {
    let out = args.get("out").ok_or_else(providers_usage)?;
    let public = providers::keygen(Path::new(out)).map_err(Outcome::Failed)?;
    say!("{out}\n{}", public.display());
    Ok(())
}

fn providers_build(args: &Args) -> Result<(), Outcome> {
    let out = args.get("out").ok_or_else(providers_usage)?;
    let version = args
        .parsed("version")?
        .unwrap_or_else(providers::default_version);
    let roots = agents::system_roots(None).map_err(Outcome::Failed)?;
    let snapshot = runtime()?
        .block_on(providers::build(version, roots))
        .map_err(Outcome::Failed)?;
    std::fs::write(out, snapshot).map_err(|e| Outcome::Failed(format!("{out}: {e}")))?;
    say!("{out}: version {version}");
    Ok(())
}

fn providers_sign(args: &Args, snapshot: &str) -> Result<(), Outcome> {
    let key = args.get("key").ok_or_else(providers_usage)?;
    let sig = providers::sign(Path::new(key), Path::new(snapshot)).map_err(Outcome::Failed)?;
    say!("{}", sig.display());
    Ok(())
}

fn enrol(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(
        args,
        &[
            "cert",
            "key",
            "name",
            "days",
            "config",
            "spiffe-id",
            "ttl-secs",
        ],
    )?;
    match args.positional.as_slice() {
        [command] if command == "ca" => enrol_ca(&args),
        [command] if command == "token" => enrol_token(&args),
        [command] if command == "revoke" => enrol_revoke(&args),
        _ => Err(enrol_usage().into()),
    }
}

fn enrol_usage() -> UsageError {
    UsageError("usage: tunnelward enrol ca|token|revoke (see --help)".into())
}

fn enrol_ca(args: &Args) -> Result<(), Outcome> {
    let cert = args.get("cert").ok_or_else(enrol_usage)?;
    let key = args.get("key").ok_or_else(enrol_usage)?;
    let name = args.get("name").unwrap_or("Tunnelward enrolment CA");
    let days = args.parsed("days")?.unwrap_or(3650);
    enrol::make_ca(Path::new(cert), Path::new(key), name, days).map_err(Outcome::Failed)?;
    say!("enrolment CA written; name both files in [enrolment] ca_cert and ca_key");
    Ok(())
}

/// The gateway file and SPIFFE ID every enrol command but `ca` needs.
fn enrol_target(args: &Args) -> Result<(&Path, &str), UsageError> {
    let config = args.get("config").ok_or_else(enrol_usage)?;
    let id = args.get("spiffe-id").ok_or_else(enrol_usage)?;
    Ok((Path::new(config), id))
}

fn enrol_token(args: &Args) -> Result<(), Outcome> {
    let (config, id) = enrol_target(args)?;
    let ttl = std::time::Duration::from_secs(args.parsed("ttl-secs")?.unwrap_or(3600));
    say!(
        "{}",
        enrol::token(config, id, ttl).map_err(Outcome::Failed)?
    );
    Ok(())
}

fn enrol_revoke(args: &Args) -> Result<(), Outcome> {
    let (config, id) = enrol_target(args)?;
    if enrol::revoke(config, id).map_err(Outcome::Failed)? {
        say!("{id}: revoked; its SVID lapses when it expires");
        Ok(())
    } else {
        Err(Outcome::Failed(format!("{id} is not enrolled")))
    }
}

fn policy(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["policy"])?;
    let usage = || UsageError("usage: tunnelward policy test --policy <file> <cases>".into());
    let ([command, cases], Some(file)) = (args.positional.as_slice(), args.get("policy")) else {
        return Err(usage().into());
    };
    if command != "test" {
        return Err(usage().into());
    }
    let (report, passed) =
        policy::test(Path::new(file), Path::new(cases)).map_err(Outcome::Failed)?;
    say!("{report}");
    passed
        .then_some(())
        .ok_or_else(|| Outcome::Failed("a policy case failed".into()))
}

fn receipt(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["key"])?;
    let usage = || UsageError("usage: tunnelward receipt verify --key <file.pub> <receipt>".into());
    let ([command, receipt], Some(key)) = (args.positional.as_slice(), args.get("key")) else {
        return Err(usage().into());
    };
    if command != "verify" {
        return Err(usage().into());
    }
    let fields = audit::verify_receipt(Path::new(key), receipt).map_err(Outcome::Failed)?;
    say!("{fields}");
    Ok(())
}

fn attest_usage() -> UsageError {
    UsageError(
        "usage: tunnelward attest verify (--key <file.pub> | --config <file> --route <route>) <bundle>"
            .into(),
    )
}

/// `--key`, or `--config` with `--route`, but not both.
fn attest_check(args: &Args) -> Result<attest::Check<'_>, UsageError> {
    match (args.get("key"), args.get("config"), args.get("route")) {
        (Some(keys), None, None) => Ok(attest::Check::Keys(
            keys.split(',').map(std::path::PathBuf::from).collect(),
        )),
        (None, Some(config), Some(route)) => Ok(attest::Check::Gateway(Path::new(config), route)),
        _ => Err(attest_usage()),
    }
}

fn attest(args: &[String]) -> Result<(), Outcome> {
    let args = Args::parse(args, &["key", "config", "route"])?;
    let [command, bundle] = args.positional.as_slice() else {
        return Err(attest_usage().into());
    };
    if command != "verify" {
        return Err(attest_usage().into());
    }
    let check = attest_check(&args)?;
    let report = attest::verify(Path::new(bundle), &check).map_err(Outcome::Failed)?;
    say!("{report}");
    Ok(())
}

type Command = fn(&[String]) -> Result<(), Outcome>;

/// Every command, by the names that call it.
const COMMANDS: [(&[&str], Command); 22] = [
    (&["-h", "--help"], |_| {
        show!("{USAGE}");
        Ok(())
    }),
    (&["-V", "--version"], |_| {
        say!("tunnelward {}", env!("CARGO_PKG_VERSION"));
        Ok(())
    }),
    (&["dev"], dev),
    (&["gateway"], gateway),
    (&["connector"], connector),
    (&["config"], config_check),
    (&["doctor"], doctor),
    (&["providers"], providers),
    (&["enrol"], enrol),
    (&["policy"], policy),
    (&["audit"], audit_cmd::command),
    (&["receipt"], receipt),
    (&["answer"], answers::command),
    (&["attest"], attest),
    (&["tools"], tools::command),
    (&["conformance"], conformance::command),
    (&["control"], control::command),
    (&["crypto"], crypto::command),
    (&["operator"], operator::command),
    (&["blind"], blind::command),
    (&["man"], man::command),
    (&["completions"], completions::command),
];

/// `tunnelward dev --help` asks for help, not for a flag named help;
/// after `--`, the words are a stdio server's, `--help` included.
fn asks_help(rest: &[String]) -> bool {
    rest.iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "-h" || a == "--help")
}

fn dispatch(args: &[String]) -> Outcome {
    let (name, rest) = match args.split_first() {
        Some((name, rest)) => (name.as_str(), rest),
        None => ("--help", &[][..]),
    };
    let name = if asks_help(rest) { "--help" } else { name };
    let command = COMMANDS
        .iter()
        .find(|(names, _)| names.contains(&name))
        .map(|(_, command)| *command);
    let result = match command {
        Some(command) => command(rest),
        None => Err(UsageError(format!("unexpected argument '{name}'")).into()),
    };
    result.err().unwrap_or(Outcome::Done)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Outcome::Done => ExitCode::SUCCESS,
        Outcome::Failed(message) => {
            say_err!("error: {message}");
            ExitCode::FAILURE
        }
        Outcome::Usage(UsageError(message)) => {
            say_err!("error: {message}\n\n{USAGE}");
            ExitCode::from(USAGE_ERROR)
        }
    }
}
