<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0018: The .NET SDK takes ML-DSA and ML-KEM from the platform and writes the 25519 halves

- Status: Accepted, receipt verification implemented in 0.0.27
- Date: 2026-12-08

## Context

The SDKs verify receipts (ADR 0008) and, for gateway-blind mode, seal
calls (ADR 0016). Both use a classical and a post-quantum algorithm
together: receipts are signed with Ed25519 and ML-DSA-65 (ADR 0007),
blind mode encapsulates with X-Wing, X25519 and ML-KEM-768. The
TypeScript and Java SDKs find all four in their runtimes.

.NET 10 has ML-DSA (`MLDsa`) and ML-KEM (`MLKem`), but only where the
operating system provides them: Windows with CNG's post-quantum
algorithms, Linux with OpenSSL 3.5 or later. On macOS both report
`IsSupported = false`. .NET has no Ed25519 and no X25519 on any
platform.

The options were a NuGet package that has all four (BouncyCastle), all
four written here, or the platform's post-quantum algorithms with the
two 25519 algorithms written here. Rule 7 of AGENTS.md asks for no new
dependency.

## Decision

- **ML-DSA-65 and ML-KEM-768 come from the platform.** Where it lacks
  them, the SDK throws `PlatformNotSupportedException` naming what is
  needed, and `Receipt.IsSupported` says so beforehand. It never falls
  back to the classical half alone.
- **Ed25519 verification is written here** (`Ed25519.cs`), a port of
  RFC 8032's reference code (section 6): extended coordinates,
  non-canonical points and an `s` at or above the group order refused,
  and the cofactorless check `[s]B = R + [k]A`. It uses `BigInteger`,
  which is not constant time; verification handles only public values,
  so this leaks nothing. The class is internal and verifies only.
- **X25519 will be written here** for blind mode, separately and
  constant time, because it handles the agent's ephemeral secret. It is
  not in 0.0.27.

## Evidence

- `crates/tw-audit/tests/sdk_ed25519.rs` is a differential test against
  aws-lc, the gateway's own Ed25519: 64 fresh keys, each with a valid
  signature and seven tamperings (public key, R, S and message bits,
  `S + L`, a non-canonical R, a short signature), and five edge cases
  with small-order and malformed keys. aws-lc decides every expected
  verdict. Dropping the `s < L` check or the `y < p` check each fails
  it.
- RFC 8032's first test vector verifies, and fails with one byte
  changed.
- `crates/tw-audit/tests/sdk_receipts.rs` gives the .NET verifier the
  same 11 receipts as the TypeScript and Java ones, on .NET 10 with
  OpenSSL 3.5 (Alpine 3.23). A verifier that skips the ML-DSA half fails
  it.

## Consequences

- The .NET SDK works on Windows and on Linux with OpenSSL 3.5; on macOS
  it reports that it cannot, rather than verify half a signature.
  `scripts/sdk-interop.sh` runs the .NET receipt check in a Linux
  container there (`scripts/dotnet-linux.sh`).
- Two more implementations to keep: Ed25519 verification is about 130
  lines and fixed by RFC 8032; the differential test runs with every
  interop check.
- If .NET adds Ed25519 and X25519, the SDK switches to them and keeps
  the tests.
