// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

using System;

namespace Tunnelward;

/// <summary>
/// X25519 (RFC 7748), which .NET does not provide: a port of TweetNaCl's
/// <c>crypto_scalarmult</c> (public domain). It handles the agent's
/// ephemeral secret, so it is constant time: field elements are sixteen
/// 16-bit limbs in <see cref="long"/>s, the Montgomery ladder runs 255
/// steps whatever the scalar, swaps are masked, and nothing branches or
/// indexes on secret data.
/// </summary>
internal static class X25519
{
    /// <summary>(A - 2) / 4 = 121665, as a field element.</summary>
    private static readonly long[] A24 = [0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// <summary>The base point, u = 9.</summary>
    public static ReadOnlySpan<byte> BasePoint => [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// <summary>
    /// X25519(<paramref name="scalar"/>, <paramref name="u"/>), both 32
    /// bytes, into <paramref name="output"/>. False when the result is all
    /// zeros (a small-order <paramref name="u"/>), which a caller must refuse.
    /// </summary>
    public static bool ScalarMult(Span<byte> output, ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> u)
    {
        if (output.Length != 32 || scalar.Length != 32 || u.Length != 32)
        {
            throw new ArgumentException("X25519 takes 32-byte values");
        }
        Span<byte> z = stackalloc byte[32];
        scalar.CopyTo(z);
        z[31] = (byte)((z[31] & 127) | 64);
        z[0] &= 248;
        long[] x = Unpack(u);
        long[] a = new long[16], b = (long[])x.Clone(), c = new long[16], d = new long[16];
        long[] e = new long[16], f = new long[16];
        a[0] = d[0] = 1;
        for (int i = 254; i >= 0; --i)
        {
            long r = (z[i >> 3] >> (i & 7)) & 1;
            Swap(a, b, r);
            Swap(c, d, r);
            Add(e, a, c);
            Sub(a, a, c);
            Add(c, b, d);
            Sub(b, b, d);
            Mul(d, e, e);
            Mul(f, a, a);
            Mul(a, c, a);
            Mul(c, b, e);
            Add(e, a, c);
            Sub(a, a, c);
            Mul(b, a, a);
            Sub(c, d, f);
            Mul(a, c, A24);
            Add(a, a, d);
            Mul(c, c, a);
            Mul(a, d, f);
            Mul(d, b, x);
            Mul(b, e, e);
            Swap(a, b, r);
            Swap(c, d, r);
        }
        z.Clear();
        Invert(c, c);
        Mul(a, a, c);
        Pack(output, a);
        int nonzero = 0;
        foreach (byte o in output)
        {
            nonzero |= o;
        }
        return nonzero != 0;
    }

    private static long[] Unpack(ReadOnlySpan<byte> n)
    {
        long[] o = new long[16];
        for (int i = 0; i < 16; i++)
        {
            o[i] = n[2 * i] + ((long)n[2 * i + 1] << 8);
        }
        o[15] &= 0x7fff;
        return o;
    }

    /// <summary>Swaps <paramref name="p"/> and <paramref name="q"/> when <paramref name="bit"/> is 1, by mask.</summary>
    private static void Swap(long[] p, long[] q, long bit)
    {
        long mask = ~(bit - 1);
        for (int i = 0; i < 16; i++)
        {
            long t = mask & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    private static void Carry(long[] o)
    {
        for (int i = 0; i < 15; i++)
        {
            o[i] += 1L << 16;
            long c = o[i] >> 16;
            o[i + 1] += c - 1;
            o[i] -= c << 16;
        }
        o[15] += 1L << 16;
        long last = o[15] >> 16;
        o[0] += 38 * (last - 1);
        o[15] -= last << 16;
    }

    private static void Add(long[] o, long[] a, long[] b)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] = a[i] + b[i];
        }
    }

    private static void Sub(long[] o, long[] a, long[] b)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] = a[i] - b[i];
        }
    }

    private static void Mul(long[] o, long[] a, long[] b)
    {
        Span<long> t = stackalloc long[31];
        for (int i = 0; i < 16; i++)
        {
            for (int j = 0; j < 16; j++)
            {
                t[i + j] += a[i] * b[j];
            }
        }
        for (int i = 0; i < 15; i++)
        {
            t[i] += 38 * t[i + 16];
        }
        for (int i = 0; i < 16; i++)
        {
            o[i] = t[i];
        }
        Carry(o);
        Carry(o);
    }

    /// <summary>i^(p-2), by a fixed chain: the exponent is public.</summary>
    private static void Invert(long[] o, long[] i)
    {
        long[] c = (long[])i.Clone();
        for (int a = 253; a >= 0; a--)
        {
            Mul(c, c, c);
            if (a != 2 && a != 4)
            {
                Mul(c, c, i);
            }
        }
        c.CopyTo(o, 0);
    }

    private static void Pack(Span<byte> o, long[] n)
    {
        long[] t = (long[])n.Clone(), m = new long[16];
        Carry(t);
        Carry(t);
        Carry(t);
        for (int j = 0; j < 2; j++)
        {
            m[0] = t[0] - 0xffed;
            for (int i = 1; i < 15; i++)
            {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            long borrow = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            Swap(t, m, 1 - borrow);
        }
        for (int i = 0; i < 16; i++)
        {
            o[2 * i] = (byte)(t[i] & 0xff);
            o[2 * i + 1] = (byte)(t[i] >> 8);
        }
    }
}
