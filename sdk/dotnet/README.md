<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Call receipts: .NET verifier

`Receipt.Verify` checks a `tw-receipt` header offline, the way
`tunnelward receipt verify` does
([ADR 0008](../../docs/adr/0008-audit-log-and-receipts.md)): the
composite signature (Ed25519 and ML-DSA-65, both must verify,
[ADR 0007](../../docs/adr/0007-composite-signatures.md)), the format
version and the key id. .NET 10, nothing else.

ML-DSA comes from the platform: Windows, or Linux with OpenSSL 3.5 or
later. Elsewhere, macOS included, `Receipt.IsSupported` is false and
`Verify` throws `PlatformNotSupportedException` rather than check half
the signature. .NET has no Ed25519, so the SDK verifies it itself
([ADR 0018](../../docs/adr/0018-dotnet-sdk-crypto.md)).

```csharp
using Tunnelward;

// The gateway's audit.key.pub, in hex, from its operator: never from the answer.
byte[] key = Convert.FromHexString(File.ReadAllText("audit.key.pub").Trim());
try
{
    string json = Receipt.Verify(key, response.Headers.GetValues("tw-receipt").First());
    // json is {"v":1,"issued":...,"key":"...","request_id":"...",...,"decision":"forwarded","status":200}
    using JsonDocument receipt = JsonDocument.Parse(json);
}
catch (InvalidReceiptException e)
{
    // e.Error: Malformed, Signature, Payload or Key
}
```

A receipt proves what the gateway saw and decided, not the answer's
body. Checked against receipts the Rust gateway issues, and its Ed25519
against aws-lc's, by `scripts/sdk-interop.sh`; not yet published to
NuGet.
