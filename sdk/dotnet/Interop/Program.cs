// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// The .NET side of the interop checks, run by the Rust tests:
//   receipt <key, base64url>  reads one receipt per line; prints
//                             "ok <payload JSON>" or "error <kind>"
//                             (crates/tw-audit/tests/sdk_receipts.rs)
//   answer                    reads "<key> <token> <request> <answer>",
//                             key and bodies in base64url; prints
//                             "ok <payload JSON>" or "error <kind>"
//                             (crates/tw-mcp/tests/answer_vectors.rs)
//   blind <key, base64url>    reads a tools/call, prints it sealed; reads
//                             the sealed answer, prints it opened
//                             (crates/tw-mcp/tests/sdk_interop.rs)
//   x25519                    reads "<scalar> <u>" in hex per line;
//                             prints X25519 in hex, or "zero"
//                             (crates/tw-mcp/tests/sdk_x25519.rs)
//   ed25519                   reads "<public> <message> <signature>" in
//                             hex per line; prints "ok" or "bad"
//                             (crates/tw-audit/tests/sdk_ed25519.rs)
//
// A refusal ends the run with 1 and the reason on stderr, not with an
// unhandled exception: the process then exits normally, so a coverage
// run (scripts/sdk-coverage.sh) still writes what it counted.
using System;
using System.IO;
using System.Security.Cryptography;
using Tunnelward;

try
{
    return args switch
    {
        ["receipt", string key] => Receipts(key),
        ["answer"] => Answers(),
        ["blind", string key] => Exchange(key),
        ["x25519"] => Agreements(),
        ["ed25519"] => Signatures(),
        _ => Usage(),
    };
}
catch (Exception e) when (e is ArgumentException or CryptographicException or InvalidDataException)
{
    Console.Error.WriteLine(e.Message);
    return 1;
}

static int Usage()
{
    Console.Error.WriteLine("usage: Interop receipt <key> | answer | blind <key> | x25519 | ed25519");
    return 2;
}

static int Receipts(string key)
{
    byte[] publicKey = FromBase64Url(key);
    TextReader input = Console.In;
    for (string? line = input.ReadLine(); line != null; line = input.ReadLine())
    {
        try
        {
            Console.WriteLine("ok " + Receipt.Verify(publicKey, line));
        }
        catch (InvalidReceiptException e)
        {
            Console.WriteLine("error " + e.Error.ToString().ToLowerInvariant());
        }
        Console.Out.Flush();
    }
    return 0;
}

static int Answers()
{
    TextReader input = Console.In;
    for (string? line = input.ReadLine(); line != null; line = input.ReadLine())
    {
        string[] parts = line.Split(' ');
        try
        {
            Console.WriteLine("ok " + Answer.Verify(FromBase64Url(parts[0]), parts[1], FromBase64Url(parts[2]), FromBase64Url(parts[3])));
        }
        catch (InvalidAnswerException e)
        {
            Console.WriteLine("error " + e.Error.ToString().ToLowerInvariant());
        }
        Console.Out.Flush();
    }
    return 0;
}

static int Signatures()
{
    TextReader input = Console.In;
    for (string? line = input.ReadLine(); line != null; line = input.ReadLine())
    {
        string[] parts = line.Split(' ');
        bool ok = parts.Length == 3 && Ed25519.Verify(
            Convert.FromHexString(parts[0]), Convert.FromHexString(parts[1]), Convert.FromHexString(parts[2]));
        Console.WriteLine(ok ? "ok" : "bad");
        Console.Out.Flush();
    }
    return 0;
}

static byte[] FromBase64Url(string text) =>
    Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (text.Length % 4)) % 4));

static int Exchange(string key)
{
    string call = Console.ReadLine() ?? throw new InvalidDataException("no call");
    (string body, ResponseKey responseKey) = Blind.SealCall(call, FromBase64Url(key));
    Console.WriteLine(body);
    Console.Out.Flush();
    string answer = Console.ReadLine() ?? throw new InvalidDataException("no answer");
    Console.WriteLine(Blind.OpenAnswer(answer, responseKey));
    return 0;
}

static int Agreements()
{
    TextReader input = Console.In;
    byte[] output = new byte[32];
    for (string? line = input.ReadLine(); line != null; line = input.ReadLine())
    {
        string[] parts = line.Split(' ');
        bool nonzero = X25519.ScalarMult(output, Convert.FromHexString(parts[0]), Convert.FromHexString(parts[1]));
        Console.WriteLine(nonzero ? Convert.ToHexStringLower(output) : "zero");
        Console.Out.Flush();
    }
    return 0;
}
