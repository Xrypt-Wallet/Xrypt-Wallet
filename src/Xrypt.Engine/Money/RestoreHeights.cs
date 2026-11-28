// The estimate in ApproximateTip (its constants and its method) is adapted from Monero:
// wallet2::get_approximate_blockchain_height in src/wallet/wallet2.cpp, with the hard-fork constants of
// src/hardforks/hardforks.cpp. Monero's license applies to that part:
//
// Copyright (c) 2014-2024, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
// list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
// this list of conditions and the following disclaimer in the documentation
// and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors
// may be used to endorse or promote products derived from this software without
// specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// The rest of this file is under Xrypt's own license (see LICENSE).

using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Money;

/// <summary>
/// Chooses and checks restore heights. A restore height above the block that holds a payment hides the payment
/// until the wallet is restored again from an earlier height, so a height reported by a node is capped at what the
/// clock says the chain can have reached.
/// </summary>
public static class RestoreHeights
{
    /// <summary>
    /// The number of blocks (about one day of two-minute blocks) by which a new seed's restore height stays below
    /// the tip it was derived from. The margin covers a reorg or a node slightly ahead of its peers and costs only
    /// seconds of scanning.
    /// </summary>
    public const ulong SafetyMargin = 720;

    private const long SecondsPerBlock = 120; // DIFFICULTY_TARGET_V2

    /// <summary>
    /// Returns the clock-based chain height estimate that wallet2 uses to cap the target height a daemon claims
    /// (wallet2::get_approximate_blockchain_height). The estimate is the network's latest hard-fork block, plus one
    /// block for every 120 seconds since that fork, minus a fixed correction per network. The constants match
    /// src/hardforks/hardforks.cpp and src/wallet/wallet2.cpp in the Monero sources.
    /// </summary>
    public static ulong ApproximateTip(MoneroNetwork network, DateTimeOffset now)
    {
        (ulong forkBlock, long forkTime, ulong correction) = network switch
        {
            MoneroNetwork.Testnet => (1_983_520UL, 1652813400L, 26_600UL),
            MoneroNetwork.Stagenet => (1_151_720UL, 1656629118L, 48_600UL),
            _ => (2_689_608UL, 1656629118L, 33_600UL),
        };

        long nowSeconds = now.ToUnixTimeSeconds();
        ulong estimate;
        if (nowSeconds > forkTime)
        {
            estimate = forkBlock + (ulong)((nowSeconds - forkTime) / SecondsPerBlock);
        }
        else
        {
            // With a clock set before the latest fork, wallet2 counts backwards and returns 0 once it passes genesis.
            ulong blocksUntilFork = (ulong)((forkTime - nowSeconds) / SecondsPerBlock);
            if (forkBlock <= blocksUntilFork)
            {
                return 0;
            }

            estimate = forkBlock - blocksUntilFork;
        }

        return estimate > correction ? estimate - correction : estimate;
    }

    /// <summary>
    /// Returns the height a seed created at <paramref name="now"/> may scan from: the lower of the reported tip and
    /// <see cref="ApproximateTip"/>, less <see cref="SafetyMargin"/>. A broken or dishonest node that claims a height
    /// far in the future cannot move the start past the clock estimate. The lower value can only add scanning time;
    /// it cannot cause a missed payment. A private regtest chain is far below the estimate, so its real tip applies.
    /// </summary>
    public static ulong ForNewSeed(ulong reportedTip, MoneroNetwork network, DateTimeOffset now)
    {
        ulong trusted = Math.Min(reportedTip, ApproximateTip(network, now));
        return trusted > SafetyMargin ? trusted - SafetyMargin : 0;
    }

    /// <summary>
    /// The number of blocks (about 139 days) a typed restore height may exceed <see cref="ApproximateTip"/> while no
    /// node is available to report the real tip. The estimate is intentionally low, so the limit only rejects heights
    /// that no chain could have reached, such as typos or a height from another network, and never a recent one.
    /// </summary>
    public const ulong UnverifiedTipSlack = 100_000;

    /// <summary>
    /// Returns true when <paramref name="height"/> lies beyond <see cref="ApproximateTip"/> plus
    /// <see cref="UnverifiedTipSlack"/> plus <see cref="SafetyMargin"/>. It applies when the node's tip is unknown;
    /// such a height would scan nothing and the wallet would look empty.
    /// </summary>
    public static bool IsBeyondPlausibleTip(ulong height, MoneroNetwork network, DateTimeOffset now)
    {
        ulong estimate = ApproximateTip(network, now);
        return estimate > 0 && height > estimate + UnverifiedTipSlack + SafetyMargin;
    }

    /// <summary>
    /// Returns the highest value an open wallet's restore height may be raised to. That is the tip its node reports,
    /// capped at <see cref="ApproximateTip"/> as in <see cref="ForNewSeed"/> but without the margin, because the user
    /// picks the height. A node that claims a tip far in the future therefore cannot lift a height past the clock
    /// estimate, where it would hide payments. The result is 0 when the tip is unknown, since nothing can be verified.
    /// </summary>
    public static ulong HighestRaise(ulong reportedTip, MoneroNetwork network, DateTimeOffset now) =>
        reportedTip == 0 ? 0 : Math.Min(reportedTip, ApproximateTip(network, now));
}
