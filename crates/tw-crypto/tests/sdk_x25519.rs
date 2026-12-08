// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The .NET SDK's own X25519 (`sdk/dotnet/Tunnelward/X25519.cs`; .NET has
//! none), which gateway-blind mode uses for the agent's half of X-Wing,
//! against aws-lc's, the one the connector uses: RFC 7748's vectors, then
//! random scalars on random, edge and malformed u-coordinates. aws-lc
//! decides every expected answer. Needs .NET 10, so it is ignored by
//! default; `scripts/sdk-interop.sh` runs it.
//!
//! The SDK runs as `<program> x25519`, reads `<scalar> <u>` in hex per
//! line and prints the result in hex, or `zero` for an all-zero result,
//! which both sides refuse.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// A case: scalar, u, and the expected result in hex or `zero`.
type Case = (Vec<u8>, Vec<u8>, String);

/// RFC 7748 section 5.2: scalar, u, result.
const RFC_7748: [[&str; 3]; 2] = [
    [
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    ],
    [
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    ],
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _w = write!(out, "{b:02x}");
        out
    })
}

fn unhex(text: &str) -> Res<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}

/// aws-lc's X25519, or `zero` when it refuses an all-zero result.
fn aws_lc(scalar: &[u8], u: &[u8]) -> Res<String> {
    let private = PrivateKey::from_private_key(&X25519, scalar)?;
    let peer = UnparsedPublicKey::new(&X25519, u);
    Ok(
        agreement::agree(&private, peer, (), |shared| Ok(hex(shared)))
            .unwrap_or_else(|()| "zero".into()),
    )
}

/// u-coordinates that are not random: small order, non-canonical, the
/// top bit set.
fn edge_us() -> Vec<Vec<u8>> {
    let mut us = vec![vec![0; 32], {
        let mut one = vec![0; 32];
        one[0] = 1;
        one
    }];
    // p - 1, p and p + 1, little-endian.
    for low in [0xec, 0xed, 0xee] {
        let mut u = vec![0xff; 32];
        u[0] = low;
        u[31] = 0x7f;
        us.push(u);
    }
    us.push(vec![0xff; 32]);
    // A point of order 8, from libsodium's list of small-order points.
    us.push(
        unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .unwrap_or_default(),
    );
    us
}

/// Every case: RFC 7748's, then random scalars on random and edge u.
fn cases() -> Res<Vec<Case>> {
    let rng = SystemRandom::new();
    let mut cases = Vec::new();
    for [scalar, u, expected] in RFC_7748 {
        let (scalar, u) = (unhex(scalar)?, unhex(u)?);
        assert_eq!(aws_lc(&scalar, &u)?, expected, "aws-lc on RFC 7748");
        cases.push((scalar, u, expected.to_owned()));
    }
    let mut us = edge_us();
    for _ in 0..64 {
        let mut u = vec![0; 32];
        rng.fill(&mut u)?;
        us.push(u);
    }
    for u in us {
        let mut scalar = vec![0; 32];
        rng.fill(&mut scalar)?;
        let expected = aws_lc(&scalar, &u)?;
        cases.push((scalar, u, expected));
    }
    Ok(cases)
}

fn dotnet() -> Res<Child> {
    Ok(
        Command::new(std::env::var("DOTNET").unwrap_or_else(|_| "dotnet".into()))
            .args(["run", "-c", "Release", "--project"])
            .arg(repo().join("sdk/dotnet/Interop"))
            .args(["--", "x25519"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    )
}

#[test]
#[ignore = "needs .NET 10: scripts/sdk-interop.sh"]
fn the_dotnet_x25519_agrees_with_aws_lc() -> Res<()> {
    let cases = cases()?;
    let mut child = dotnet()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    let mut zeros = 0;
    for (scalar, u, expected) in &cases {
        writeln!(stdin, "{} {}", hex(scalar), hex(u))?;
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        assert_eq!(line.trim_end(), expected, "u = {}", hex(u));
        zeros += usize::from(expected == "zero");
    }
    drop(stdin);
    assert!(child.wait()?.success());
    assert!(zeros >= 2, "the small-order u give zero: {zeros}");
    Ok(())
}
