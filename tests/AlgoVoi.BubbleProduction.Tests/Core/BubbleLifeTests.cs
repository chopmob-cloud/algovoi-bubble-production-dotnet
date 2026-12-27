using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class BubbleLifeTests
{
    [Fact]
    public void MatchesPythonFixture()
    {
        var life = Fixtures.Root.GetProperty("bubble_life");
        var seed = Fixtures.HexBytes(life, "seed");
        var k3 = BubbleLife.KeyAt(seed, 3);
        var keyAtMap = life.GetProperty("key_at");
        Assert.Equal(keyAtMap.GetProperty("3").GetString()!, Bytes.BytesToHex(k3));
        Assert.Equal(BubbleLife.Ratchet(seed, 2), BubbleLife.KeyAt(seed, 2));
        Assert.Equal(seed, BubbleLife.KeyAt(seed, 1));

        var sealKey = BubbleLife.KeyAt(seed, 7);
        var sealMap = life.GetProperty("seal");
        Assert.Equal(sealMap.GetProperty("key").GetString()!, Bytes.BytesToHex(sealKey));
        var epoch = sealMap.GetProperty("epoch").GetInt64();
        var habitat = Fixtures.HexBytes(sealMap, "habitat");
        var blob = Fixtures.HexBytes(sealMap, "blob");
        var opened = BubbleLife.Open(sealKey, blob, epoch, habitat);
        Assert.Equal(sealMap.GetProperty("plaintext").GetString()!, Bytes.BytesToHex(opened));
        Assert.Throws<LifeException>(() => BubbleLife.Open(sealKey, blob, 8, habitat));
        Assert.Throws<LifeException>(() =>
            BubbleLife.Open(sealKey, blob, epoch, Bytes.Utf8("other")));

        var fresh = BubbleLife.Seal(sealKey, Bytes.Utf8("fresh"), 7, Bytes.Utf8("h"));
        Assert.Equal(BubbleLife.LifeNonceBytes + BubbleLife.LifeTagBytes + 5, fresh.Length);
        var plaintext = BubbleLife.Open(sealKey, fresh, 7, Bytes.Utf8("h"));
        Assert.Equal(Bytes.Utf8("fresh"), plaintext);
        var tampered = (byte[])fresh.Clone();
        tampered[^1] ^= 1;
        var error = Assert.Throws<LifeException>(() =>
            BubbleLife.Open(sealKey, tampered, 7, Bytes.Utf8("h")));
        Assert.Equal("decryption failed", error.Message);
    }

    [Fact]
    public void RefusalsMatchReferenceMessages()
    {
        var seed = Enumerable.Repeat((byte)7, BubbleLife.LifeKeyBytes).ToArray();
        Assert.Equal(
            "Key must be 32 bytes",
            Assert.Throws<LifeException>(() => BubbleLife.KeyAt(seed[..31], 1)).Message);
        Assert.Equal(
            "epoch must be an integer >= 1 for key_at",
            Assert.Throws<LifeException>(() => BubbleLife.KeyAt(seed, 0)).Message);
        Assert.Equal(
            "epoch exceeds the supported maximum",
            Assert.Throws<LifeException>(() => BubbleLife.KeyAt(seed, BubbleLife.LifeMaxEpoch + 1)).Message);
        Assert.Equal(
            "epoch must be an integer >= 2 for ratchet",
            Assert.Throws<LifeException>(() => BubbleLife.Ratchet(seed, 1)).Message);
        Assert.Equal(
            "epoch exceeds the supported maximum",
            Assert.Throws<LifeException>(() => BubbleLife.Ratchet(seed, BubbleLife.LifeMaxEpoch + 1)).Message);
        Assert.Equal(
            "Key must be 32 bytes",
            Assert.Throws<LifeException>(() => BubbleLife.Seal(seed[..31], Bytes.Utf8("x"), 1, Bytes.Utf8("h"))).Message);
        Assert.Equal(
            "epoch must be an integer in [1, MAX_EPOCH] for AAD",
            Assert.Throws<LifeException>(() => BubbleLife.Seal(seed, Bytes.Utf8("x"), 0, Bytes.Utf8("h"))).Message);
        Assert.Equal(
            "Key must be 32 bytes",
            Assert.Throws<LifeException>(() => BubbleLife.Open(seed[..31], new byte[28], 1, Bytes.Utf8("h"))).Message);
        Assert.Equal(
            "blob is too short",
            Assert.Throws<LifeException>(() => BubbleLife.Open(seed, new byte[27], 1, Bytes.Utf8("h"))).Message);
        Assert.Equal(
            "epoch must be an integer in [1, MAX_EPOCH] for AAD",
            Assert.Throws<LifeException>(() => BubbleLife.Open(seed, new byte[28], 0, Bytes.Utf8("h"))).Message);
        var blob = BubbleLife.Seal(seed, Bytes.Utf8("x"), 1, Bytes.Utf8("h"));
        var otherKey = Enumerable.Repeat((byte)8, BubbleLife.LifeKeyBytes).ToArray();
        Assert.Equal(
            "decryption failed",
            Assert.Throws<LifeException>(() => BubbleLife.Open(otherKey, blob, 1, Bytes.Utf8("h"))).Message);
    }

    [Fact]
    public void PoliciesHealthOpenableAndAdvance()
    {
        var death = BubbleLife.DeathPolicy(2);
        Assert.Equal("alive", BubbleLife.LifeHealth(death, 2));
        Assert.Equal("dead", BubbleLife.LifeHealth(death, 3));
        Assert.True(BubbleLife.LifeOpenable(death, 5, 5, 2));
        Assert.False(BubbleLife.LifeOpenable(death, 4, 5, 2));
        Assert.False(BubbleLife.LifeOpenable(death, 5, 5, 3));
        Assert.False(BubbleLife.LifeOpenable(death, 6, 5, 0));

        var dormancy = BubbleLife.DormancyPolicy(1, 3);
        Assert.Equal("alive", BubbleLife.LifeHealth(dormancy, 1));
        Assert.Equal("starving", BubbleLife.LifeHealth(dormancy, 2));
        Assert.Equal("dead", BubbleLife.LifeHealth(dormancy, 4));
        Assert.True(BubbleLife.LifeOpenable(dormancy, 2, 5, 2));
        Assert.False(BubbleLife.LifeOpenable(dormancy, 1, 5, 2));
        Assert.False(BubbleLife.LifeOpenable(dormancy, 5, 5, 4));

        Assert.Equal(2, BubbleLife.Advance(1));
        Assert.Equal(
            "current_epoch must be a positive integer",
            Assert.Throws<LifeException>(() => BubbleLife.Advance(0)).Message);
        Assert.Equal(
            "current_epoch cannot advance past MAX_EPOCH",
            Assert.Throws<LifeException>(() => BubbleLife.Advance(BubbleLife.LifeMaxEpoch)).Message);

        Assert.Equal(
            "stale_after_days must be a non-negative integer",
            Assert.Throws<LifeException>(() => BubbleLife.DeathPolicy(-1)).Message);
        Assert.Equal(
            "day counts must be non-negative",
            Assert.Throws<LifeException>(() => BubbleLife.DormancyPolicy(-1, 1)).Message);
        Assert.Equal(
            "destroy_after_days must be >= stale_after_days",
            Assert.Throws<LifeException>(() => BubbleLife.DormancyPolicy(3, 2)).Message);

        Assert.Equal(
            "unknown policy",
            Assert.Throws<LifeException>(() => BubbleLife.MakePolicy(new BubbleLife.LifePolicy
            {
                Name = "other",
                StaleAfterDays = 0,
                DestroyAfterDays = null,
                RetainsPast = false,
            })).Message);
        Assert.Equal(
            "stale_after_days must be a non-negative integer",
            Assert.Throws<LifeException>(() => BubbleLife.MakePolicy(new BubbleLife.LifePolicy
            {
                Name = "death",
                StaleAfterDays = -1,
                DestroyAfterDays = null,
                RetainsPast = false,
            })).Message);
        Assert.Equal(
            "destroy_after_days must be >= stale_after_days",
            Assert.Throws<LifeException>(() => BubbleLife.MakePolicy(new BubbleLife.LifePolicy
            {
                Name = "dormancy",
                StaleAfterDays = 1,
                DestroyAfterDays = 0,
                RetainsPast = true,
            })).Message);
        Assert.Equal(
            "dormancy requires destroy_after_days",
            Assert.Throws<LifeException>(() => BubbleLife.MakePolicy(new BubbleLife.LifePolicy
            {
                Name = "dormancy",
                StaleAfterDays = 1,
                DestroyAfterDays = null,
                RetainsPast = true,
            })).Message);
        Assert.Equal(
            "death policy cannot retain past epochs",
            Assert.Throws<LifeException>(() => BubbleLife.MakePolicy(new BubbleLife.LifePolicy
            {
                Name = "death",
                StaleAfterDays = 1,
                DestroyAfterDays = 1,
                RetainsPast = true,
            })).Message);
        Assert.Equal(
            "days_idle cannot be negative",
            Assert.Throws<LifeException>(() => BubbleLife.LifeHealth(death, -1)).Message);
        Assert.Equal(
            "epoch arguments must be integers in [1, MAX_EPOCH]",
            Assert.Throws<LifeException>(() => BubbleLife.LifeOpenable(death, 0, 1, 0)).Message);

        var bogus = new BubbleLife.LifePolicy
        {
            Name = "bogus",
            StaleAfterDays = 0,
            DestroyAfterDays = null,
            RetainsPast = false,
        };
        Assert.Equal(
            "unknown policy",
            Assert.Throws<LifeException>(() => BubbleLife.LifeHealth(bogus, 0)).Message);
        Assert.Equal(
            "unknown policy",
            Assert.Throws<LifeException>(() => BubbleLife.LifeOpenable(bogus, 1, 1, 0)).Message);

        var missingDestroy = new BubbleLife.LifePolicy
        {
            Name = dormancy.Name,
            StaleAfterDays = dormancy.StaleAfterDays,
            DestroyAfterDays = null,
            RetainsPast = dormancy.RetainsPast,
        };
        Assert.Equal(
            "dormancy requires destroy_after_days",
            Assert.Throws<LifeException>(() => BubbleLife.LifeHealth(missingDestroy, 2)).Message);
        Assert.False(BubbleLife.LifeOpenable(missingDestroy, 1, 1, 0));
    }
}
