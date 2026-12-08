// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: GPL-3.0-only

//! The .NET SDK's own Ed25519 verifier (`sdk/dotnet/Tunnelward/Ed25519.cs`;
//! .NET has none) against aws-lc's, the one the gateway uses: on valid
//! signatures and on each way to tamper with one, the two must agree.
//! aws-lc decides each expected verdict, so no case is labelled by hand.
//! Needs .NET 10, so it is ignored by default; `scripts/sdk-interop.sh`
//! runs it.
//!
//! The verifier runs as `<program> ed25519`, reads
//! `<public> <message> <signature>` in hex per line and prints `ok` or
//! `bad`.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// The group order L, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The identity point, (0, 1).
const IDENTITY: [u8; 32] = {
    let mut p = [0; 32];
    p[0] = 1;
    p
};

/// y = p + 1, a non-canonical encoding of the identity's y.
const NON_CANONICAL: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xee;
    p[31] = 0x7f;
    p
};

/// A case: its name, public key, message and signature.
type Case = (String, Vec<u8>, Vec<u8>, Vec<u8>);

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `a + b`, both 32 bytes little-endian, without the carry out.
fn add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut carry = 0u16;
    a.iter()
        .zip(b)
        .map(|(x, y)| {
            let sum = u16::from(*x) + u16::from(*y) + carry;
            carry = sum >> 8;
            sum.to_le_bytes()[0]
        })
        .collect()
}

/// A copy of `bytes` with bit `bit` of byte `at` flipped.
fn flipped(bytes: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.get_mut(at) {
        *b ^= 1 << bit;
    }
    out
}

/// A valid signature by a fresh key and every tampering of it.
fn tamperings(round: usize, rng: &SystemRandom) -> Res<Vec<Case>> {
    let key = Ed25519KeyPair::generate()?;
    let public = key.public_key().as_ref().to_vec();
    let mut message = vec![0; round * 7 % 300];
    rng.fill(&mut message)?;
    let sig = key.sign(&message).as_ref().to_vec();
    let (r, s) = sig.split_at(32);
    let at = round % 32;
    let bit = u8::try_from(round % 8)?;
    let case = |what: &str, public: Vec<u8>, message: Vec<u8>, sig: Vec<u8>| {
        (format!("{what} (round {round})"), public, message, sig)
    };
    let signed = |what: &str, sig: Vec<u8>| case(what, public.clone(), message.clone(), sig);
    let mut cases = vec![
        signed("valid", sig.clone()),
        signed("R bit", flipped(&sig, at, bit)),
        signed("S bit", flipped(&sig, 32 + at, bit)),
        signed("S + L", [r, &add(s, &ORDER)].concat()),
        signed("non-canonical R", [&NON_CANONICAL, s].concat()),
        signed("short", sig[..63].to_vec()),
        case(
            "public key bit",
            flipped(&public, at, bit),
            message.clone(),
            sig.clone(),
        ),
    ];
    if !message.is_empty() {
        let changed = flipped(&message, at % message.len(), bit);
        cases.push(case("message bit", public.clone(), changed, sig.clone()));
    }
    Ok(cases)
}

/// Edge cases with no honest signer: small-order and malformed keys.
fn edges() -> Vec<Case> {
    let zeros = [0u8; 32];
    let mut negative_zero = IDENTITY;
    negative_zero[31] |= 0x80;
    [
        (
            "identity key, identity R, S = 0",
            IDENTITY,
            [IDENTITY, zeros].concat(),
        ),
        (
            "identity key, S = 0, R = 0",
            IDENTITY,
            [zeros, zeros].concat(),
        ),
        (
            "key x = 0 with the sign bit",
            negative_zero,
            [IDENTITY, zeros].concat(),
        ),
        (
            "non-canonical key",
            NON_CANONICAL,
            [IDENTITY, zeros].concat(),
        ),
        ("all-ones key", [0xff; 32], [IDENTITY, zeros].concat()),
    ]
    .into_iter()
    .map(|(name, key, sig)| (name.to_owned(), key.to_vec(), b"edge".to_vec(), sig))
    .collect()
}

fn aws_lc(public: &[u8], message: &[u8], signature: &[u8]) -> &'static str {
    let ok = UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .is_ok();
    if ok { "ok" } else { "bad" }
}

/// Every case: the edge cases, then 64 fresh keys' tamperings.
fn all_cases() -> Res<Vec<Case>> {
    let rng = SystemRandom::new();
    let mut cases = edges();
    for round in 0..64 {
        cases.extend(tamperings(round, &rng)?);
    }
    Ok(cases)
}

/// The .NET verifier, started.
fn dotnet() -> Res<Child> {
    Ok(
        Command::new(std::env::var("DOTNET").unwrap_or_else(|_| "dotnet".into()))
            .args(["run", "-c", "Release", "--project"])
            .arg(repo().join("sdk/dotnet/Interop"))
            .args(["--", "ed25519"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    )
}

#[test]
#[ignore = "needs .NET 10: scripts/sdk-interop.sh"]
fn the_dotnet_ed25519_agrees_with_aws_lc() -> Res<()> {
    let cases = all_cases()?;
    let mut child = dotnet()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    let mut valid = 0;
    for (name, public, message, signature) in &cases {
        let expected = aws_lc(public, message, signature);
        writeln!(stdin, "{} {} {}", hex(public), hex(message), hex(signature))?;
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        assert_eq!(line.trim_end(), expected, "{name}");
        valid += usize::from(expected == "ok");
    }
    drop(stdin);
    assert!(child.wait()?.success());
    let refused = cases.len() - valid;
    assert!(
        valid >= 64 && refused >= 64 * 6,
        "{valid} valid, {refused} refused"
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _w = write!(out, "{b:02x}");
        out
    })
}
