// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Tunnelward;

/// <summary>Why an answer token does not verify, as <c>tunnelward answer verify</c> says.</summary>
public enum AnswerError
{
    /// <summary>Not two base64url parts, or too long.</summary>
    Malformed,

    /// <summary>The signature does not verify under the connector's key.</summary>
    Signature,

    /// <summary>The payload is not a token of a known version.</summary>
    Payload,

    /// <summary>Signed by a key other than the one given.</summary>
    Key,

    /// <summary>The request body is not the one the connector got.</summary>
    Request,

    /// <summary>The answer body is not the one the connector sent.</summary>
    Answer,
}

/// <summary>An answer token that did not verify.</summary>
public sealed class InvalidAnswerException : Exception
{
    /// <summary>A token that did not verify, for <paramref name="error"/>.</summary>
    public InvalidAnswerException(AnswerError error)
        : base(Describe(error))
    {
        Error = error;
    }

    /// <summary>Not used: an answer error always has a reason.</summary>
    public InvalidAnswerException()
        : this(AnswerError.Malformed)
    {
    }

    /// <summary>Not used: an answer error always has a reason.</summary>
    public InvalidAnswerException(string message)
        : base(message)
    {
    }

    /// <summary>Not used: an answer error always has a reason.</summary>
    public InvalidAnswerException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Why.</summary>
    public AnswerError Error { get; }

    private static string Describe(AnswerError error) => error switch
    {
        AnswerError.Signature => "the signature does not verify under the connector's key",
        AnswerError.Payload => "not an answer token of a known version",
        AnswerError.Key => "signed by another key",
        AnswerError.Request => "the request is not the one the connector got",
        AnswerError.Answer => "the answer is not the one the connector sent",
        _ => "not an answer token",
    };
}

/// <summary>
/// Tunnelward connector-signed answers, verified offline (ADR 0023).
/// </summary>
/// <remarks>
/// A connector with an <c>[answers]</c> key answers each <c>tools/call</c> it
/// holds whole with a <c>tw-answer</c> header: <c>&lt;payload&gt;.&lt;signature&gt;</c>,
/// the shape of a receipt under its own label. The payload names the SHA-256
/// of the request body the connector got and of the answer body it sent; the
/// agent hashes what it sent and what it got, so a gateway that changed
/// either is caught, having no connector key. Needs ML-DSA from the platform,
/// as <see cref="Receipt"/> does. Get the connector's answer key from the
/// server's owner, never from the gateway.
/// </remarks>
public static class Answer
{
    private const int MaxLength = 16 * 1024;

    private static ReadOnlySpan<byte> Label => "tunnelward answer v1\0"u8;

    /// <summary>
    /// The payload of <paramref name="token"/> (a <c>tw-answer</c> header), as
    /// JSON, if <paramref name="publicKey"/> (the connector's composite answer
    /// key, 1,984 bytes) signed it over exactly <paramref name="request"/>, the
    /// body the agent sent, and <paramref name="answer"/>, the body it got.
    /// </summary>
    /// <exception cref="InvalidAnswerException">It did not, with the reason.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform has no ML-DSA.</exception>
    public static string Verify(ReadOnlySpan<byte> publicKey, string token, ReadOnlySpan<byte> request, ReadOnlySpan<byte> answer)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (!Receipt.IsSupported)
        {
            throw new PlatformNotSupportedException("answer verification needs ML-DSA: Windows, or Linux with OpenSSL 3.5 or later");
        }
        byte[] payload = SignedPayload(publicKey, token);
        using JsonDocument doc = Parse(payload);
        JsonElement root = doc.RootElement;
        if (root.GetProperty("key").GetString() != Receipt.KeyId(publicKey))
        {
            throw new InvalidAnswerException(AnswerError.Key);
        }
        if (root.GetProperty("request_digest").GetString() != Sha256(request))
        {
            throw new InvalidAnswerException(AnswerError.Request);
        }
        if (root.GetProperty("answer_digest").GetString() != Sha256(answer))
        {
            throw new InvalidAnswerException(AnswerError.Answer);
        }
        return Encoding.UTF8.GetString(payload);
    }

    /// <summary>The payload of <paramref name="token"/>, if <paramref name="publicKey"/> signed it.</summary>
    private static byte[] SignedPayload(ReadOnlySpan<byte> publicKey, string token)
    {
        string trimmed = token.Trim();
        int dot = trimmed.IndexOf('.', StringComparison.Ordinal);
        if (trimmed.Length > MaxLength || dot < 0)
        {
            throw new InvalidAnswerException(AnswerError.Malformed);
        }
        byte[]? payload = Receipt.DecodeBase64Url(trimmed[..dot]);
        byte[]? signature = Receipt.DecodeBase64Url(trimmed[(dot + 1)..]);
        if (payload == null || signature == null)
        {
            throw new InvalidAnswerException(AnswerError.Malformed);
        }
        byte[] message = new byte[Label.Length + payload.Length];
        Label.CopyTo(message);
        payload.CopyTo(message.AsSpan(Label.Length));
        if (!Receipt.CompositeVerify(publicKey, message, signature))
        {
            throw new InvalidAnswerException(AnswerError.Signature);
        }
        return payload;
    }

    /// <summary>The payload as JSON, when it has every field of a version 1 token, of its type.</summary>
    private static JsonDocument Parse(byte[] payload)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(payload);
        }
        catch (JsonException)
        {
            throw new InvalidAnswerException(AnswerError.Payload);
        }
        if (!WellFormed(doc.RootElement))
        {
            doc.Dispose();
            throw new InvalidAnswerException(AnswerError.Payload);
        }
        return doc;
    }

    private static bool WellFormed(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object
        && root.TryGetProperty("v", out JsonElement v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out long version) && version == 1
        && root.TryGetProperty("issued", out JsonElement issued) && issued.ValueKind == JsonValueKind.Number && issued.TryGetUInt64(out _)
        && root.TryGetProperty("status", out JsonElement status) && status.ValueKind == JsonValueKind.Number && status.TryGetUInt16(out _)
        && IsString(root, "key") && IsString(root, "request_digest") && IsString(root, "answer_digest")
        && (!root.TryGetProperty("request_id", out JsonElement id) || id.ValueKind is JsonValueKind.Null or JsonValueKind.String);

    private static bool IsString(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String;

    private static string Sha256(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
}
