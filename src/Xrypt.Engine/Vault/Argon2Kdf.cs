// Adapted from Konscious.Security.Cryptography.Argon2 1.3.1 (Argon2Core, Argon2iCore, Argon2idCore and ModifiedBlake2),
// commit 4ed95a5377e411506ca6868409b5c7d7ecaa859b of https://github.com/kmaragon/Konscious.Security.Cryptography.
// Changed for Xrypt: Argon2id only, all memory in one native allocation that is zeroed before it is freed, one thread
// for each lane instead of tasks, and a derivation that can fail or be cancelled part of the way through.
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
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Argon2id, version 1.3 (RFC 9106), whose memory can be erased. The blocks, from the last of which the key can be
/// computed again, the first hash of the password, and every buffer that holds a part of either are in one native
/// allocation. It is zeroed and freed on every way out: a finished derivation, a cancelled one, and one that failed
/// because the system refused memory or a thread. The threads of the lanes are the derivation's own, and each clears
/// the part of its stack it used before it ends.
/// </summary>
internal static unsafe class Argon2Kdf
{
    /// <summary>The most memory a derivation takes, as <see cref="VaultCipher.Argon2Parameters"/> allows. It also keeps every
    /// size below 2 GiB, so offsets in bytes fit an int.</summary>
    internal const int MaxMemoryKib = 1024 * 1024;

    private const int Version = 0x13;
    private const int TypeArgon2id = 2;
    private const int Slices = 4; // the synchronization points of a pass
    private const int BlockWords = 128;
    private const int BlockBytes = BlockWords * sizeof(ulong);
    private const int SeedBytes = Blake2b.MaxHashBytes + (2 * sizeof(int)); // the first hash, then two numbers
    private const int MaxLanes = 255;
    private const int LaneStackBytes = 256 * 1024;

    /// <summary>What a test can watch or break. The app never passes one.</summary>
    internal class Hooks
    {
        /// <summary>Runs before the memory is allocated, and can throw as the allocation does.</summary>
        public Action? Allocating { get; init; }

        /// <summary>Runs before the thread of a lane starts, and can throw as the start does.</summary>
        public Action<int>? StartingLane { get; init; }

        /// <summary>Runs on the thread of a lane before it fills a segment: the pass, the slice and the lane.</summary>
        public Action<int, int, int>? FillingSegment { get; init; }

        /// <summary>Runs with the address and size of the memory, before it is zeroed.</summary>
        public Action<IntPtr, int>? Clearing { get; init; }

        /// <summary>Runs with the address and size of the memory, after it is zeroed and before it is freed.</summary>
        public Action<IntPtr, int>? Freeing { get; init; }
    }

    /// <summary>The working memory of one lane, apart from its blocks. The thread that runs lane 0 also uses it for the
    /// first hash and for the key.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Scratch
    {
        public Blake2b.State Hash;
        public fixed byte Seed[SeedBytes];
        public fixed byte Chunk[Blake2b.MaxHashBytes];
        public fixed ulong Mixed[BlockWords];
        public fixed ulong Input[BlockWords];
        public fixed ulong Middle[BlockWords];
        public fixed ulong Addresses[BlockWords];
        public fixed ulong Zero[BlockWords];
    }

    /// <summary>
    /// Derives <paramref name="tag"/> from <paramref name="password"/> and <paramref name="salt"/>. The caller owns all
    /// three buffers. <paramref name="tag"/> is written only when the derivation is complete.
    /// </summary>
    /// <exception cref="OutOfMemoryException">The system refused the memory or a thread.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancel"/> was cancelled.</exception>
    public static void DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int memoryKib, int passes, int lanes, Span<byte> tag,
        ReadOnlySpan<byte> secret = default, ReadOnlySpan<byte> associatedData = default, Hooks? hooks = null, CancellationToken cancel = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(passes, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(lanes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(lanes, MaxLanes);
        ArgumentOutOfRangeException.ThrowIfLessThan(memoryKib, 2 * Slices * lanes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(memoryKib, MaxMemoryKib);
        ArgumentOutOfRangeException.ThrowIfLessThan(tag.Length, 4, nameof(tag));
        if (!BitConverter.IsLittleEndian)
        {
            throw new PlatformNotSupportedException("The key derivation needs a little-endian processor."); // a wrong key is worse than none
        }

        cancel.ThrowIfCancellationRequested();
        using var fill = new Fill(memoryKib, passes, lanes, hooks, cancel);
        fill.Allocate();
        fill.Run(password, salt, memoryKib, tag, secret, associatedData);
    }

    /// <summary>One derivation: its memory, its threads and what went wrong first.</summary>
    private sealed class Fill : IDisposable
    {
        private readonly int _passes;
        private readonly int _lanes;
        private readonly int _segmentLength; // in blocks
        private readonly int _laneLength;    // in blocks
        private readonly Hooks? _hooks;
        private readonly CancellationToken _cancel;
        private readonly CancellationTokenSource _stop;
        private readonly Barrier _barrier;
        private readonly List<Thread> _threads;

        private int _memoryBytes;
        private byte* _memory;
        private Scratch* _scratch; // one for each lane
        private ulong* _blocks;    // lane after lane
        private Exception? _failure;

        public Fill(int memoryKib, int passes, int lanes, Hooks? hooks, CancellationToken cancel)
        {
            // The memory is rounded down so that every segment has the same number of blocks.
            _passes = passes;
            _lanes = lanes;
            _segmentLength = memoryKib / (lanes * Slices);
            _laneLength = _segmentLength * Slices;
            _hooks = hooks;
            _cancel = cancel;
            _stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            _barrier = new Barrier(lanes);
            _threads = new List<Thread>(lanes);
        }

        /// <summary>Takes all the memory at once, so a refusal comes before there is anything to clear.</summary>
        public void Allocate()
        {
            int scratchBytes = _lanes * sizeof(Scratch);
            int scratchBlocks = (scratchBytes + BlockBytes - 1) / BlockBytes; // keeps the blocks aligned
            _memoryBytes = checked((scratchBlocks + (_laneLength * _lanes)) * BlockBytes);
            _hooks?.Allocating?.Invoke();
            _memory = (byte*)NativeMemory.AlignedAlloc((nuint)_memoryBytes, 64);
            _scratch = (Scratch*)_memory;
            _blocks = (ulong*)(_memory + (scratchBlocks * BlockBytes));

            // The blocks themselves are written in the first pass before anything reads them.
            new Span<byte>(_memory, scratchBytes).Clear();
        }

        public void Run(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int memoryKib, Span<byte> tag, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> associatedData)
        {
            // The threads start, and wait, before the password is touched, so a refused thread ends the derivation while
            // the memory holds nothing yet.
            for (int lane = 1; lane < _lanes; lane++)
            {
                StartLane(lane);
            }

            FirstBlocks(password, salt, memoryKib, tag.Length, secret, associatedData);
            RunLane(0);
            JoinLanes();
            _cancel.ThrowIfCancellationRequested();
            if (_failure is not null)
            {
                ExceptionDispatchInfo.Throw(_failure);
            }

            _stop.Token.ThrowIfCancellationRequested(); // a lane that saw the stop left blocks unfilled, so no key is made from them
            Finish(tag);
        }

        /// <summary>Ends the lanes still running, then zeroes and frees the memory. Nothing else may touch the memory by
        /// then, so every thread is waited for first; a lane notices the stop within 256 blocks.</summary>
        public void Dispose()
        {
            if (_threads.Count > 0)
            {
                _stop.Cancel();
                JoinLanes();
            }

            if (_memory is not null)
            {
                Free();
            }

            _barrier.Dispose();
            _stop.Dispose();
        }

        private void Free()
        {
            _hooks?.Clearing?.Invoke((IntPtr)_memory, _memoryBytes);
            CryptographicOperations.ZeroMemory(new Span<byte>(_memory, _memoryBytes));
            _hooks?.Freeing?.Invoke((IntPtr)_memory, _memoryBytes);
            NativeMemory.AlignedFree(_memory);
            _memory = null;
            _scratch = null;
            _blocks = null;
            WipeStack(); // lane 0, the first hash and the key were computed on this thread
        }

        private void StartLane(int lane)
        {
            var thread = new Thread(() => RunLane(lane), LaneStackBytes) { IsBackground = true, Name = "Key derivation" };
            _hooks?.StartingLane?.Invoke(lane);
            thread.UnsafeStart(); // without the caller's execution context, which would outlive the call in the thread
            _threads.Add(thread);
        }

        private void JoinLanes()
        {
            foreach (Thread thread in _threads)
            {
                thread.Join();
            }

            _threads.Clear();
        }

        /// <summary>Fills a lane, slice by slice, and waits for the other lanes before each. A lane that fails stops the
        /// others, so none waits for it forever.</summary>
        private void RunLane(int lane)
        {
            try
            {
                for (int pass = 0; pass < _passes; pass++)
                {
                    for (int slice = 0; slice < Slices; slice++)
                    {
                        _barrier.SignalAndWait(_stop.Token);
                        _hooks?.FillingSegment?.Invoke(pass, slice, lane);
                        FillSegment(pass, slice, lane);
                    }
                }
            }
            catch (Exception ex)
            {
                Interlocked.CompareExchange(ref _failure, ex, null); // the first one is the cause
                _stop.Cancel();
            }
            finally
            {
                WipeStack();
            }
        }

        private ulong* Block(int lane, int index) => _blocks + ((((long)lane * _laneLength) + index) * BlockWords);

        /// <summary>Hashes the password and the settings (H0 of the RFC) and makes the first two blocks of every lane from
        /// it.</summary>
        private void FirstBlocks(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int memoryKib, int tagBytes, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> associatedData)
        {
            Blake2b.State* hash = &_scratch->Hash;
            Blake2b.Initialize(hash, Blake2b.MaxHashBytes);
            Blake2b.Update(hash, _lanes);
            Blake2b.Update(hash, tagBytes);
            Blake2b.Update(hash, memoryKib); // as asked for, not as rounded
            Blake2b.Update(hash, _passes);
            Blake2b.Update(hash, Version);
            Blake2b.Update(hash, TypeArgon2id);
            UpdateWithLength(hash, password);
            UpdateWithLength(hash, salt);
            UpdateWithLength(hash, secret);
            UpdateWithLength(hash, associatedData);

            var seed = new Span<byte>(_scratch->Seed, SeedBytes);
            Blake2b.Finish(hash, seed);
            int* numbers = (int*)(_scratch->Seed + Blake2b.MaxHashBytes);
            for (int lane = 0; lane < _lanes; lane++)
            {
                numbers[1] = lane;
                for (int index = 0; index < 2; index++)
                {
                    numbers[0] = index;
                    LongHash(seed, new Span<byte>(Block(lane, index), BlockBytes));
                }
            }

            CryptographicOperations.ZeroMemory(seed);
        }

        private static void UpdateWithLength(Blake2b.State* hash, ReadOnlySpan<byte> data)
        {
            Blake2b.Update(hash, data.Length);
            Blake2b.Update(hash, data);
        }

        /// <summary>The variable-length hash of Argon2 (H' of the RFC): halves of a chain of 64-byte hashes, then a last hash
        /// for the rest.</summary>
        private void LongHash(ReadOnlySpan<byte> input, Span<byte> output)
        {
            const int Half = Blake2b.MaxHashBytes / 2;
            Blake2b.State* hash = &_scratch->Hash;
            var chunk = new Span<byte>(_scratch->Chunk, Blake2b.MaxHashBytes);

            Blake2b.Initialize(hash, Math.Min(output.Length, Blake2b.MaxHashBytes));
            Blake2b.Update(hash, output.Length);
            Blake2b.Update(hash, input);
            if (output.Length <= Blake2b.MaxHashBytes)
            {
                Blake2b.Finish(hash, output);
                return;
            }

            Blake2b.Finish(hash, chunk);
            chunk[..Half].CopyTo(output);
            output = output[Half..];
            while (output.Length > Blake2b.MaxHashBytes)
            {
                Blake2b.Initialize(hash, Blake2b.MaxHashBytes);
                Blake2b.Update(hash, chunk);
                Blake2b.Finish(hash, chunk);
                chunk[..Half].CopyTo(output);
                output = output[Half..];
            }

            Blake2b.Initialize(hash, output.Length);
            Blake2b.Update(hash, chunk);
            Blake2b.Finish(hash, output);
            CryptographicOperations.ZeroMemory(chunk);
        }

        /// <summary>Joins the last blocks of all lanes in the first of them and hashes it into the key.</summary>
        private void Finish(Span<byte> tag)
        {
            ulong* last = Block(0, _laneLength - 1);
            for (int lane = 1; lane < _lanes; lane++)
            {
                ulong* other = Block(lane, _laneLength - 1);
                for (int i = 0; i < BlockWords; i++)
                {
                    last[i] ^= other[i];
                }
            }

            LongHash(new ReadOnlySpan<byte>(last, BlockBytes), tag);
        }

        private void FillSegment(int pass, int slice, int lane)
        {
            Scratch* scratch = _scratch + lane;

            // Argon2id picks the blocks of the first half of the first pass without looking at the memory, so the pattern
            // of reads says nothing about the password. After that the previous block picks the next one.
            bool isIndependent = pass == 0 && slice < Slices / 2;
            if (isIndependent)
            {
                scratch->Input[0] = (ulong)pass;
                scratch->Input[1] = (ulong)lane;
                scratch->Input[2] = (ulong)slice;
                scratch->Input[3] = (ulong)(_laneLength * _lanes);
                scratch->Input[4] = (ulong)_passes;
                scratch->Input[5] = TypeArgon2id;
                scratch->Input[6] = 0;
            }

            int start = pass == 0 && slice == 0 ? 2 : 0; // the first two blocks of a lane exist already
            int current = (slice * _segmentLength) + start;
            int previous = current == 0 ? _laneLength - 1 : current - 1;
            for (int index = start; index < _segmentLength; index++)
            {
                if ((index & 0xFF) == 0 && _stop.IsCancellationRequested)
                {
                    return; // the caller sees the stop
                }

                ulong* previousBlock = Block(lane, previous);
                ulong random;
                if (isIndependent)
                {
                    if (index % BlockWords == 0 || index == start)
                    {
                        NextAddresses(scratch);
                    }

                    random = scratch->Addresses[index % BlockWords];
                }
                else
                {
                    random = previousBlock[0];
                }

                int referenceLane = pass == 0 && slice == 0 ? lane : (int)((uint)(random >> 32) % (uint)_lanes);
                int referenceIndex = ReferenceIndex(referenceLane == lane, (uint)random, pass, slice, index);
                Compress(Block(lane, current), Block(referenceLane, referenceIndex), previousBlock, scratch->Mixed, isFirstWrite: pass == 0);
                previous = current;
                current++;
            }
        }

        private static void NextAddresses(Scratch* scratch)
        {
            scratch->Input[6]++;
            Compress(scratch->Middle, scratch->Input, scratch->Zero, scratch->Mixed, isFirstWrite: true);
            Compress(scratch->Addresses, scratch->Middle, scratch->Zero, scratch->Mixed, isFirstWrite: true);
        }

        /// <summary>Maps 32 random bits to a block that is finished and may be read (section 3.4.2 of the RFC).</summary>
        private int ReferenceIndex(bool isSameLane, uint random, int pass, int slice, int index)
        {
            uint finished = pass == 0 ? (uint)(slice * _segmentLength) : (uint)(_laneLength - _segmentLength);
            uint area = isSameLane
                ? finished + (uint)index - 1
                : finished - (index == 0 ? 1U : 0U);

            ulong position = random;
            position = (position * position) >> 32;
            position = area - 1 - ((area * position) >> 32);
            uint first = pass == 0 || slice == Slices - 1 ? 0 : (uint)(slice + 1) * (uint)_segmentLength;
            return (int)((first + position) % (uint)_laneLength);
        }

        /// <summary>The compression function G: mixes two blocks into a third. The first pass overwrites the block, and the
        /// later ones add to it.</summary>
        private static void Compress(ulong* destination, ulong* reference, ulong* previous, ulong* mixed, bool isFirstWrite)
        {
            if (isFirstWrite)
            {
                for (int i = 0; i < BlockWords; i++)
                {
                    ulong word = reference[i] ^ previous[i];
                    mixed[i] = word;
                    destination[i] = word;
                }
            }
            else
            {
                for (int i = 0; i < BlockWords; i++)
                {
                    ulong word = reference[i] ^ previous[i];
                    mixed[i] = word;
                    destination[i] ^= word;
                }
            }

            for (int i = 0; i < 8; i++)
            {
                MixRow(mixed + (i * 16));
            }

            for (int i = 0; i < 8; i++)
            {
                MixColumn(mixed + (i * 2));
            }

            for (int i = 0; i < BlockWords; i++)
            {
                destination[i] ^= mixed[i];
            }
        }

        /// <summary>One round of BLAKE2b with multiplications over 16 words in a row.</summary>
        private static void MixRow(ulong* v)
        {
            Mix(v, 0, 4, 8, 12);
            Mix(v, 1, 5, 9, 13);
            Mix(v, 2, 6, 10, 14);
            Mix(v, 3, 7, 11, 15);
            Mix(v, 0, 5, 10, 15);
            Mix(v, 1, 6, 11, 12);
            Mix(v, 2, 7, 8, 13);
            Mix(v, 3, 4, 9, 14);
        }

        /// <summary>The same round over 16 words taken in pairs, 16 words apart.</summary>
        private static void MixColumn(ulong* v)
        {
            Mix(v, 0, 32, 64, 96);
            Mix(v, 1, 33, 65, 97);
            Mix(v, 16, 48, 80, 112);
            Mix(v, 17, 49, 81, 113);
            Mix(v, 0, 33, 80, 113);
            Mix(v, 1, 48, 81, 96);
            Mix(v, 16, 49, 64, 97);
            Mix(v, 17, 32, 65, 112);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Mix(ulong* v, int ia, int ib, int ic, int id)
        {
            ulong a = v[ia], b = v[ib], c = v[ic], d = v[id];
            a += b + (2 * ((ulong)(uint)a * (uint)b));
            d = BitOperations.RotateRight(d ^ a, 32);
            c += d + (2 * ((ulong)(uint)c * (uint)d));
            b = BitOperations.RotateRight(b ^ c, 24);
            a += b + (2 * ((ulong)(uint)a * (uint)b));
            d = BitOperations.RotateRight(d ^ a, 16);
            c += d + (2 * ((ulong)(uint)c * (uint)d));
            b = BitOperations.RotateRight(b ^ c, 63);
            v[ia] = a;
            v[ib] = b;
            v[ic] = c;
            v[id] = d;
        }

        /// <summary>Clears the stack below the caller, where the methods above kept words of the blocks that did not fit the
        /// registers. The system hands the stack of an ended thread to the next one as it is.</summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void WipeStack()
        {
            const int Bytes = 16 * 1024;
            byte* below = stackalloc byte[Bytes];
            CryptographicOperations.ZeroMemory(new Span<byte>(below, Bytes));
        }
    }
}
