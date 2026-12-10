<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Tunnelward for .NET

The `Tunnelward` package, .NET 10 and nothing else: receipt and
connector-signed answer verification and the agent side of
gateway-blind mode. ML-DSA and
ML-KEM come from the platform: Windows, or Linux with OpenSSL 3.5 or
later. Elsewhere, macOS included, `IsSupported` is false and the calls
throw `PlatformNotSupportedException`. .NET has no Ed25519 or X25519,
so the SDK computes them itself
([ADR 0018](https://github.com/sebastienrousseau/tunnelward/blob/main/docs/adr/0018-dotnet-sdk-crypto.md)).

## Call receipts

`Receipt.Verify` checks a `tw-receipt` header offline, the way
`tunnelward receipt verify` does
([ADR 0008](https://github.com/sebastienrousseau/tunnelward/blob/main/docs/adr/0008-audit-log-and-receipts.md)): the
composite signature (Ed25519 and ML-DSA-65, both must verify,
[ADR 0007](https://github.com/sebastienrousseau/tunnelward/blob/main/docs/adr/0007-composite-signatures.md)), the format
version and the key id. .NET 10, nothing else.

Without ML-DSA, `Verify` refuses rather than check half the signature.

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
body.

## Connector-signed answers

`Answer.Verify` checks a `tw-answer` header the way
`tunnelward answer verify` does
([ADR 0023](https://github.com/sebastienrousseau/tunnelward/blob/main/docs/adr/0023-connector-signed-answers.md)):
a connector with an `[answers]` key signs the SHA-256 of the request it
got and of the answer it sent, so a gateway that changed either is
caught. Pass the exact bytes you sent and got:

```csharp
// The connector's answers.key.pub, in hex, from the server's owner: never from the gateway.
byte[] key = Convert.FromHexString(File.ReadAllText("answers.key.pub").Trim());
byte[] body = await response.Content.ReadAsByteArrayAsync();
try
{
    string json = Answer.Verify(key, response.Headers.GetValues("tw-answer").First(), requestBytes, body);
    // json is {"v":1,"issued":...,"key":"...","request_id":"...",...,"status":200}
}
catch (InvalidAnswerException e)
{
    // e.Error: Malformed, Signature, Payload, Key, Request or Answer
}
```

No `tw-answer` header means the answer was not signed: a stream, an
answer over the connector's limit, or a connector without a key.

## Gateway-blind mode (experimental)

`Blind.SealCall` seals a `tools/call`'s arguments to the connector's
X-Wing public key (HPKE, [ADR 0016](https://github.com/sebastienrousseau/tunnelward/blob/main/docs/adr/0016-gateway-blind-mode.md));
the gateway still sees the tool name but not the arguments or the
answer. `Blind.OpenAnswer` opens the answer.

```csharp
// The connector's X-Wing public key, from its operator: never through the gateway.
(string body, ResponseKey key) = Blind.SealCall(callJson, connectorPublicKey);
string sealedAnswer = await Post(body);
string answer = Blind.OpenAnswer(sealedAnswer, key);
```

## Checks

`scripts/sdk-interop.sh` checks the receipt verifier against receipts
the Rust gateway issues, the answer verifier against the vectors in
`crates/tw-mcp/tests/vectors/answer-v1.txt`, the helper against the
Rust connector side, and the SDK's Ed25519 and X25519 against aws-lc's.
Not yet published to NuGet.
