// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

using System;
using System.Numerics;
using System.Security.Cryptography;

namespace Tunnelward;

/// <summary>
/// Ed25519 signature verification (RFC 8032, section 5.1.7), which .NET
/// does not provide. A port of the RFC's reference code (section 6):
/// extended coordinates, a non-canonical point or an s at or above the
/// group order is refused, and the check is cofactorless,
/// [s]B = R + [k]A, as in the Rust gateway's verifier.
/// </summary>
/// <remarks>
/// Verification handles only public values, so this uses
/// <see cref="BigInteger"/> arithmetic, which is not constant time. Do
/// not reuse it for signing or key agreement.
/// </remarks>
internal static class Ed25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger L =
        BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493", System.Globalization.CultureInfo.InvariantCulture);
    private static readonly BigInteger D = Mod(-121665 * Inverse(121666));
    private static readonly BigInteger SqrtMinusOne = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly Point B = BasePoint();

    /// <summary>A point in extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z.</summary>
    private readonly record struct Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    /// <summary>Whether <paramref name="signature"/> (64 bytes) over <paramref name="message"/> verifies under <paramref name="publicKey"/> (32 bytes).</summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }
        if (Decompress(publicKey) is not Point a || Decompress(signature[..32]) is not Point r)
        {
            return false;
        }
        BigInteger s = Little(signature[32..]);
        if (s >= L)
        {
            return false;
        }
        byte[] hashed = new byte[64 + message.Length];
        signature[..32].CopyTo(hashed);
        publicKey.CopyTo(hashed.AsSpan(32));
        message.CopyTo(hashed.AsSpan(64));
        BigInteger k = Little(SHA512.HashData(hashed)) % L;
        return SameAs(Multiply(s, B), Add(r, Multiply(k, a)));
    }

    private static BigInteger Mod(BigInteger v)
    {
        BigInteger m = v % P;
        return m.Sign < 0 ? m + P : m;
    }

    private static BigInteger Inverse(BigInteger v) => BigInteger.ModPow(Mod(v), P - 2, P);

    private static BigInteger Little(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true, isBigEndian: false);

    private static Point Add(Point p, Point q)
    {
        BigInteger a = Mod((p.Y - p.X) * (q.Y - q.X));
        BigInteger b = Mod((p.Y + p.X) * (q.Y + q.X));
        BigInteger c = Mod(2 * p.T * q.T * D);
        BigInteger d = Mod(2 * p.Z * q.Z);
        BigInteger e = b - a, f = d - c, g = d + c, h = b + a;
        return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static Point Multiply(BigInteger s, Point p)
    {
        Point q = new(0, 1, 1, 0);
        while (s.Sign > 0)
        {
            if (!s.IsEven)
            {
                q = Add(q, p);
            }
            p = Add(p, p);
            s >>= 1;
        }
        return q;
    }

    private static bool SameAs(Point p, Point q) =>
        Mod(p.X * q.Z - q.X * p.Z).IsZero && Mod(p.Y * q.Z - q.Y * p.Z).IsZero;

    /// <summary>x from y and its sign bit, or null when no point has that y.</summary>
    private static BigInteger? RecoverX(BigInteger y, bool sign)
    {
        if (y >= P)
        {
            return null;
        }
        BigInteger x2 = Mod((y * y - 1) * Inverse(D * y * y + 1));
        if (x2.IsZero)
        {
            return sign ? null : BigInteger.Zero;
        }
        BigInteger x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (!Mod(x * x - x2).IsZero)
        {
            x = Mod(x * SqrtMinusOne);
        }
        if (!Mod(x * x - x2).IsZero)
        {
            return null;
        }
        return x.IsEven == sign ? P - x : x;
    }

    private static Point? Decompress(ReadOnlySpan<byte> encoded)
    {
        BigInteger y = Little(encoded);
        bool sign = !(y >> 255).IsZero;
        y &= (BigInteger.One << 255) - 1;
        return RecoverX(y, sign) is BigInteger x ? new Point(x, y, 1, Mod(x * y)) : null;
    }

    private static Point BasePoint()
    {
        BigInteger y = Mod(4 * Inverse(5));
        BigInteger x = RecoverX(y, false) ?? throw new InvalidOperationException("no base point");
        return new Point(x, y, 1, Mod(x * y));
    }
}
