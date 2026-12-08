// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// The .NET side of the interop checks, run by the Rust tests:
//   receipt <key, base64url>  reads one receipt per line; prints
//                             "ok <payload JSON>" or "error <kind>"
//                             (crates/tw-audit/tests/sdk_receipts.rs)
//   ed25519                   reads "<public> <message> <signature>" in
//                             hex per line; prints "ok" or "bad"
//                             (crates/tw-audit/tests/sdk_ed25519.rs)
using System;
using System.IO;
using Tunnelward;

return args switch
{
    ["receipt", string key] => Receipts(key),
    ["ed25519"] => Signatures(),
    _ => Usage(),
};

static int Usage()
{
    Console.Error.WriteLine("usage: Interop receipt <key> | Interop ed25519");
    return 2;
}

static int Receipts(string key)
{
    byte[] publicKey = Convert.FromBase64String(key.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (key.Length % 4)) % 4));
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
