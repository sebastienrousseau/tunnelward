// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Tunnelward;

/// <summary>Why a receipt does not verify, as <c>tunnelward receipt verify</c> says.</summary>
public enum ReceiptError
{
    /// <summary>Not two base64url parts, or too long.</summary>
    Malformed,

    /// <summary>The signature does not verify under the key.</summary>
    Signature,

    /// <summary>The payload is not a version 1 receipt.</summary>
    Payload,

    /// <summary>Signed by a key other than the one given.</summary>
    Key,
}

/// <summary>A receipt that did not verify.</summary>
public sealed class InvalidReceiptException : Exception
{
    /// <summary>A receipt that did not verify, for <paramref name="error"/>.</summary>
    public InvalidReceiptException(ReceiptError error)
        : base(Describe(error))
    {
        Error = error;
    }

    /// <summary>Not used: a receipt error always has a reason.</summary>
    public InvalidReceiptException()
        : this(ReceiptError.Malformed)
    {
    }

    /// <summary>Not used: a receipt error always has a reason.</summary>
    public InvalidReceiptException(string message)
        : base(message)
    {
    }

    /// <summary>Not used: a receipt error always has a reason.</summary>
    public InvalidReceiptException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Why.</summary>
    public ReceiptError Error { get; }

    private static string Describe(ReceiptError error) => error switch
    {
        ReceiptError.Signature => "the signature does not verify",
        ReceiptError.Payload => "the payload is not a version 1 receipt",
        ReceiptError.Key => "signed by another key",
        _ => "not a receipt",
    };
}

/// <summary>
/// Tunnelward signed call receipts, verified offline (ADR 0008).
/// </summary>
/// <remarks>
/// A gateway with <c>receipts = true</c> answers every call with a
/// <c>tw-receipt</c> header: <c>&lt;payload&gt;.&lt;signature&gt;</c>, both
/// unpadded base64url. The signature is composite (ADR 0007): Ed25519 then
/// ML-DSA-65 (FIPS 204) over the same labelled message, and both must
/// verify. ML-DSA comes from the platform (<see cref="MLDsa.IsSupported"/>:
/// Windows, or Linux with OpenSSL 3.5 or later); Ed25519, which .NET lacks,
/// is verified here.
/// </remarks>
public static class Receipt
{
    private const int MaxLength = 64 * 1024;
    private const int Ed25519Public = 32;
    private const int Ed25519Signature = 64;
    private const int MlDsa65Public = 1952;
    private const int MlDsa65Signature = 3309;

    /// <summary>The length of a gateway's composite receipt key, in bytes.</summary>
    public const int PublicKeyLength = Ed25519Public + MlDsa65Public;

    private static ReadOnlySpan<byte> Label => "tunnelward receipt v1\0"u8;

    private static ReadOnlySpan<byte> Domain => "tunnelward composite ML-DSA-65+Ed25519 v1\0"u8;

    /// <summary>Whether this platform can verify receipts: it has ML-DSA.</summary>
    public static bool IsSupported => MLDsa.IsSupported;

    /// <summary>The key id a gateway writes in receipts: the first 16 hex digits of the key's SHA-256.</summary>
    public static string KeyId(ReadOnlySpan<byte> publicKey) =>
        Convert.ToHexStringLower(SHA256.HashData(publicKey))[..16];

    /// <summary>
    /// The payload of the receipt in <paramref name="text"/>, as JSON, if
    /// <paramref name="publicKey"/> (the gateway's composite receipt key,
    /// 1,984 bytes) signed it.
    /// </summary>
    /// <exception cref="InvalidReceiptException">It did not, with the reason.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform has no ML-DSA.</exception>
    public static string Verify(ReadOnlySpan<byte> publicKey, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (!IsSupported)
        {
            throw new PlatformNotSupportedException("receipt verification needs ML-DSA: Windows, or Linux with OpenSSL 3.5 or later");
        }
        string trimmed = text.Trim();
        int dot = trimmed.IndexOf('.', StringComparison.Ordinal);
        if (trimmed.Length > MaxLength || dot < 0)
        {
            throw new InvalidReceiptException(ReceiptError.Malformed);
        }
        byte[] payload = FromBase64Url(trimmed[..dot]);
        byte[] signature = FromBase64Url(trimmed[(dot + 1)..]);
        byte[] message = new byte[Label.Length + payload.Length];
        Label.CopyTo(message);
        payload.CopyTo(message.AsSpan(Label.Length));
        if (!CompositeVerify(publicKey, message, signature))
        {
            throw new InvalidReceiptException(ReceiptError.Signature);
        }
        string json = Encoding.UTF8.GetString(payload);
        (long? version, string? key) = Fields(payload);
        if (version != 1)
        {
            throw new InvalidReceiptException(ReceiptError.Payload);
        }
        if (key != KeyId(publicKey))
        {
            throw new InvalidReceiptException(ReceiptError.Key);
        }
        return json;
    }

    /// <summary>The payload's <c>v</c> and <c>key</c>, or nulls when it is not a JSON object.</summary>
    private static (long? Version, string? Key) Fields(byte[] payload)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(payload);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return (null, null);
            }
            long? version = root.TryGetProperty("v", out JsonElement v) && v.TryGetInt64(out long n) ? n : null;
            string? key = root.TryGetProperty("key", out JsonElement k) && k.ValueKind == JsonValueKind.String ? k.GetString() : null;
            return (version, key);
        }
        catch (JsonException)
        {
            return (null, null);
        }
    }

    private static byte[] FromBase64Url(string text) =>
        DecodeBase64Url(text) ?? throw new InvalidReceiptException(ReceiptError.Malformed);

    /// <summary>Unpadded base64url, strictly: null for anything else. Shared with <see cref="Answer"/>.</summary>
    internal static byte[]? DecodeBase64Url(string text)
    {
        foreach (char c in text)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
            {
                return null;
            }
        }
        if (text.Length % 4 == 1)
        {
            return null;
        }
        string padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (text.Length % 4)) % 4);
        return Convert.FromBase64String(padded);
    }

    /// <summary>Whether <paramref name="signature"/> is a composite one over <paramref name="message"/>. Shared with <see cref="Answer"/>.</summary>
    internal static bool CompositeVerify(ReadOnlySpan<byte> publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != PublicKeyLength || signature.Length != Ed25519Signature + MlDsa65Signature)
        {
            return false;
        }
        byte[] labelled = new byte[Domain.Length + message.Length];
        Domain.CopyTo(labelled);
        message.CopyTo(labelled.AsSpan(Domain.Length));
        bool ed = Ed25519.Verify(publicKey[..Ed25519Public], labelled, signature.AsSpan(0, Ed25519Signature));
        bool ml = MlDsaVerify(publicKey[Ed25519Public..], labelled, signature.AsSpan(Ed25519Signature));
        return ed && ml;
    }

    private static bool MlDsaVerify(ReadOnlySpan<byte> key, byte[] message, ReadOnlySpan<byte> signature)
    {
        try
        {
            using MLDsa mlDsa = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, key);
            return mlDsa.VerifyData(message, signature);
        }
        catch (CryptographicException)
        {
            // A key the platform cannot read is not the key that signed.
            return false;
        }
    }
}
