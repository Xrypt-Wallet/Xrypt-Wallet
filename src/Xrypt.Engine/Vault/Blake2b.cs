// Adapted from Konscious.Security.Cryptography.Blake2 1.1.1 (Blake2Constants, Blake2bBase and Blake2bNormal), commit
// 4ed95a5377e411506ca6868409b5c7d7ecaa859b of https://github.com/kmaragon/Konscious.Security.Cryptography.
// Changed for Xrypt: no key and no managed buffers. The caller owns all the memory, and it is zeroed when the hash is
// finished.
//
// MIT License
//
// Copyright (c) 2017 Keef Aragon
// (c) 2024 Keef Aragon
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Xrypt.Engine.Vault;

/// <summary>
/// BLAKE2b without a key (RFC 7693), the hash inside Argon2id (<see cref="Argon2Kdf"/>). Everything it works on, the
/// message schedule and the compression state included, is in a <see cref="State"/> in memory the caller owns, so no copy
/// of the input is left where nothing clears it.
/// </summary>
internal static unsafe class Blake2b
{
    internal const int MaxHashBytes = 64;
    private const int BlockBytes = 128;
    private const int Rounds = 12;

    /// <summary>All the memory of one hash. It has to be at a fixed address: native memory, or a local variable.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct State
    {
        public fixed ulong H[8];
        public fixed ulong V[16];
        public fixed ulong M[16];
        public fixed byte Block[BlockBytes];
        public ulong BytesLow;
        public ulong BytesHigh;
        public int Filled;
        public int HashBytes;
    }

    private static ReadOnlySpan<ulong> Iv =>
    [
        0x6A09E667F3BCC908UL, 0xBB67AE8584CAA73BUL, 0x3C6EF372FE94F82BUL, 0xA54FF53A5F1D36F1UL,
        0x510E527FADE682D1UL, 0x9B05688C2B3E6C1FUL, 0x1F83D9ABFB41BD6BUL, 0x5BE0CD19137E2179UL,
    ];

    /// <summary>The order in which each of the 12 rounds takes the 16 message words. The last two repeat the first two.</summary>
    private static ReadOnlySpan<byte> Sigma =>
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
        11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
        7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
        9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
        2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
        12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
        13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
        6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
        10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
    ];

    /// <summary>Starts a hash of <paramref name="hashBytes"/> bytes (1 to 64) in <paramref name="state"/>.</summary>
    public static void Initialize(State* state, int hashBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(hashBytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(hashBytes, MaxHashBytes);
        Wipe(state);
        Iv.CopyTo(new Span<ulong>(state->H, 8));
        state->H[0] ^= 0x01010000UL ^ (uint)hashBytes;
        state->HashBytes = hashBytes;
    }

    public static void Update(State* state, ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            // A full block is compressed only when more input follows, because the last block is compressed differently.
            if (state->Filled == BlockBytes)
            {
                Count(state);
                Compress(state, isFinal: false);
                state->Filled = 0;
            }

            int take = Math.Min(data.Length, BlockBytes - state->Filled);
            data[..take].CopyTo(new Span<byte>(state->Block + state->Filled, take));
            state->Filled += take;
            data = data[take..];
        }
    }

    /// <summary>Hashes <paramref name="value"/> as four little-endian bytes, the form Argon2 gives every number.</summary>
    public static void Update(State* state, int value) => Update(state, new ReadOnlySpan<byte>(&value, sizeof(int)));

    /// <summary>Writes the hash to <paramref name="hash"/>, as long as <see cref="Initialize"/> was told, and zeroes the
    /// state.</summary>
    public static void Finish(State* state, Span<byte> hash)
    {
        Count(state);
        new Span<byte>(state->Block + state->Filled, BlockBytes - state->Filled).Clear();
        Compress(state, isFinal: true);
        new ReadOnlySpan<byte>(state->H, state->HashBytes).CopyTo(hash);
        Wipe(state);
    }

    private static void Wipe(State* state) => CryptographicOperations.ZeroMemory(new Span<byte>(state, sizeof(State)));

    private static void Count(State* state)
    {
        state->BytesLow += (ulong)state->Filled;
        if (state->BytesLow < (ulong)state->Filled)
        {
            state->BytesHigh++;
        }
    }

    private static void Compress(State* state, bool isFinal)
    {
        ulong* h = state->H;
        ulong* v = state->V;
        ulong* m = state->M;
        for (int i = 0; i < 8; i++)
        {
            v[i] = h[i];
            v[i + 8] = Iv[i];
        }

        v[12] ^= state->BytesLow;
        v[13] ^= state->BytesHigh;
        if (isFinal)
        {
            v[14] = ~v[14];
        }

        new ReadOnlySpan<byte>(state->Block, BlockBytes).CopyTo(new Span<byte>(m, BlockBytes));

        for (int round = 0; round < Rounds; round++)
        {
            ReadOnlySpan<byte> s = Sigma.Slice(round * 16, 16);
            Mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for (int i = 0; i < 8; i++)
        {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Mix(ulong* v, int a, int b, int c, int d, ulong x, ulong y)
    {
        v[a] = v[a] + v[b] + x;
        v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
    }
}
