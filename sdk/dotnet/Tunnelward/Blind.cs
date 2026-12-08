// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Tunnelward;

/// <summary>The key that opens one sealed call's answer.</summary>
public sealed class ResponseKey
{
    internal ResponseKey(byte[] key)
    {
        Key = key;
    }

    internal byte[] Key { get; }
}

/// <summary>
/// Tunnelward gateway-blind mode, agent side (ADR 0016, experimental).
/// </summary>
/// <remarks>
/// <see cref="SealCall"/> seals a <c>tools/call</c>'s arguments to a
/// connector's X-Wing public key with HPKE (RFC 9180: X-Wing, HKDF-SHA256,
/// AES-256-GCM); <see cref="OpenAnswer"/> opens the sealed answer. ML-KEM
/// and SHA3-256 come from the platform (Windows, or Linux with OpenSSL 3.5
/// or later); X25519, which .NET lacks, is computed here (ADR 0018). Get
/// the connector's public key from its operator, never through the
/// gateway.
/// </remarks>
public static class Blind
{
    private const int MlKemPublic = 1184;

    /// <summary>The length of a connector's X-Wing public key, in bytes.</summary>
    public const int PublicKeyLength = MlKemPublic + 32;

    private static ReadOnlySpan<byte> Info => "tunnelward blind v1"u8;

    private static ReadOnlySpan<byte> Response => "tunnelward blind response"u8;

    private static ReadOnlySpan<byte> XWingLabel => "\\.//^\\"u8;

    /// <summary>HPKE suite id: X-Wing (0x647a), HKDF-SHA256 (1), AES-256-GCM (2).</summary>
    private static ReadOnlySpan<byte> Suite => [(byte)'H', (byte)'P', (byte)'K', (byte)'E', 0x64, 0x7a, 0, 1, 0, 2];

    /// <summary>Whether this platform can seal: it has ML-KEM and SHA3-256.</summary>
    public static bool IsSupported => MLKem.IsSupported && SHA3_256.IsSupported;

    /// <summary>
    /// Seals the arguments of <paramref name="body"/>, one JSON-RPC
    /// <c>tools/call</c>, to the connector's X-Wing <paramref name="publicKey"/>.
    /// </summary>
    /// <returns>The body to send, and the key that opens its answer.</returns>
    /// <exception cref="ArgumentException">The body is not one tools/call, or the key is not an X-Wing key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform has no ML-KEM or SHA3-256.</exception>
    public static (string Body, ResponseKey ResponseKey) SealCall(string body, ReadOnlySpan<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (!IsSupported)
        {
            throw new PlatformNotSupportedException("gateway-blind mode needs ML-KEM and SHA3-256: Windows, or Linux with OpenSSL 3.5 or later");
        }
        JsonObject call = JsonNode.Parse(body) as JsonObject ?? throw OneCall();
        if (call["method"]?.GetValue<string>() != "tools/call" || call["params"] is not JsonObject parameters
            || parameters["name"] is not JsonValue name || !name.TryGetValue(out string? tool))
        {
            throw OneCall();
        }
        (byte[] enc, byte[] shared) = Encapsulate(publicKey);
        (byte[] key, byte[] nonce, byte[] exporter) = KeySchedule(shared);
        byte[] aad = [.. "tools/call\0"u8, .. Encoding.UTF8.GetBytes(tool)];
        string arguments = parameters["arguments"]?.ToJsonString() ?? "{}";
        byte[] ct = Seal(key, nonce, aad, Encoding.UTF8.GetBytes(arguments));
        parameters["arguments"] = new JsonObject
        {
            ["tw_blind"] = new JsonObject { ["v"] = 1, ["enc"] = Base64Url(enc), ["ct"] = Base64Url(ct) },
        };
        return (call.ToJsonString(), new ResponseKey(LabeledExpand(exporter, "sec", Response, 32)));
    }

    /// <summary>Opens the sealed answer to a call <see cref="SealCall"/> sealed.</summary>
    /// <returns>The answer as the connector's server gave it.</returns>
    /// <exception cref="ArgumentException">It is not a sealed answer.</exception>
    /// <exception cref="CryptographicException">It does not open under <paramref name="responseKey"/>.</exception>
    public static string OpenAnswer(string body, ResponseKey responseKey)
    {
        ArgumentNullException.ThrowIfNull(body);
        ArgumentNullException.ThrowIfNull(responseKey);
        JsonObject answer = JsonNode.Parse(body) as JsonObject ?? throw NotSealed();
        if (answer["result"]?["tw_blind"] is not JsonObject sealedAnswer || sealedAnswer["v"]?.GetValue<int>() != 1
            || sealedAnswer["ct"] is not JsonValue ctValue || !ctValue.TryGetValue(out string? ct))
        {
            throw NotSealed();
        }
        byte[] plain = Open(responseKey.Key, new byte[12], Response.ToArray(), FromBase64Url(ct));
        JsonObject inner = JsonNode.Parse(plain) as JsonObject ?? throw NotSealed();
        JsonObject opened = new() { ["jsonrpc"] = "2.0", ["id"] = answer["id"]?.DeepClone() };
        foreach ((string field, JsonNode? value) in inner)
        {
            opened[field] = value?.DeepClone();
        }
        return opened.ToJsonString();
    }

    private static ArgumentException OneCall() => new("gateway-blind mode seals one tools/call at a time");

    private static ArgumentException NotSealed() => new("not a sealed answer");

    /// <summary>X-Wing Encapsulate (draft-connolly-cfrg-xwing-kem-11): the ciphertext and the shared secret.</summary>
    private static (byte[] Enc, byte[] Shared) Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeyLength || !MlKemPublicOk(publicKey[..MlKemPublic]))
        {
            throw new ArgumentException("not an X-Wing public key");
        }
        ReadOnlySpan<byte> pkX = publicKey[MlKemPublic..];
        using MLKem mlKem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publicKey[..MlKemPublic]);
        mlKem.Encapsulate(out byte[] ctM, out byte[] ssM);
        byte[] ephemeral = RandomNumberGenerator.GetBytes(32);
        byte[] ctX = new byte[32], ssX = new byte[32];
        try
        {
            X25519.ScalarMult(ctX, ephemeral, X25519.BasePoint);
            if (!X25519.ScalarMult(ssX, ephemeral, pkX))
            {
                throw new ArgumentException("not an X-Wing public key");
            }
            byte[] shared = SHA3_256.HashData([.. ssM, .. ssX, .. ctX, .. pkX, .. XWingLabel]);
            return ([.. ctM, .. ctX], shared);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ephemeral);
            CryptographicOperations.ZeroMemory(ssX);
            CryptographicOperations.ZeroMemory(ssM);
        }
    }

    /// <summary>FIPS 203's encapsulation key check: every coefficient below q.</summary>
    private static bool MlKemPublicOk(ReadOnlySpan<byte> pk)
    {
        for (int i = 0; i + 2 < MlKemPublic - 32; i += 3)
        {
            int first = pk[i] | ((pk[i + 1] & 0x0f) << 8);
            int second = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
            if (first >= 3329 || second >= 3329)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>HPKE base-mode KeySchedule: the key, the base nonce and the exporter secret.</summary>
    private static (byte[] Key, byte[] Nonce, byte[] Exporter) KeySchedule(byte[] shared)
    {
        byte[] pskIdHash = LabeledExtract([], "psk_id_hash", []);
        byte[] infoHash = LabeledExtract([], "info_hash", Info);
        byte[] context = [0, .. pskIdHash, .. infoHash];
        byte[] secret = LabeledExtract(shared, "secret", []);
        return (LabeledExpand(secret, "key", context, 32), LabeledExpand(secret, "base_nonce", context, 12), LabeledExpand(secret, "exp", context, 32));
    }

    private static byte[] LabeledExtract(ReadOnlySpan<byte> salt, string label, ReadOnlySpan<byte> ikm) =>
        HMACSHA256.HashData(salt, [.. "HPKE-v1"u8, .. Suite, .. Encoding.ASCII.GetBytes(label), .. ikm]);

    private static byte[] LabeledExpand(byte[] prk, string label, ReadOnlySpan<byte> info, int length)
    {
        byte[] labeled = [(byte)(length >> 8), (byte)length, .. "HPKE-v1"u8, .. Suite, .. Encoding.ASCII.GetBytes(label), .. info];
        return HKDF.Expand(HashAlgorithmName.SHA256, prk, length, labeled);
    }

    private static byte[] Seal(byte[] key, byte[] nonce, byte[] aad, byte[] plain)
    {
        using AesGcm aes = new(key, 16);
        byte[] output = new byte[plain.Length + 16];
        aes.Encrypt(nonce, plain, output.AsSpan(0, plain.Length), output.AsSpan(plain.Length), aad);
        return output;
    }

    private static byte[] Open(byte[] key, byte[] nonce, byte[] aad, byte[] sealedBytes)
    {
        if (sealedBytes.Length < 16)
        {
            throw new CryptographicException("not a sealed answer");
        }
        using AesGcm aes = new(key, 16);
        int length = sealedBytes.Length - 16;
        byte[] plain = new byte[length];
        aes.Decrypt(nonce, sealedBytes.AsSpan(0, length), sealedBytes.AsSpan(length), plain, aad);
        return plain;
    }

    private static string Base64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] FromBase64Url(string text) =>
        Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (text.Length % 4)) % 4));
}
