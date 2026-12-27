using System.Security.Cryptography;
using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class ShamirTests
{
    [Fact]
    public void MatchesPythonFixture()
    {
        var custody = Fixtures.Root.GetProperty("era_custody");
        var shards = Fixtures.HexBytesList(custody.GetProperty("shards"));
        Assert.Equal(3, shards.Length);
        Assert.Equal(
            Fixtures.Hex(Fixtures.Root, "shamir_commitment"),
            ShamirSplit.Commitment(shards[0]));

        var metadata = custody.GetProperty("metadata");
        var threshold = metadata.GetProperty("k").GetInt32();
        var root = Fixtures.Hex(custody, "root");
        Assert.Equal(root, Bytes.BytesToHex(ShamirSplit.Combine(shards.Take(2), threshold)));
        Assert.Equal(root, Bytes.BytesToHex(ShamirSplit.Combine([shards[0], shards[2]], threshold)));
        Assert.Equal(root, Bytes.BytesToHex(ShamirSplit.Combine([shards[1], shards[2]], threshold)));

        var commitments = metadata.GetProperty("commitments").EnumerateArray().Select(item => item.GetString()!).ToArray();
        Assert.Equal(root, Bytes.BytesToHex(ShamirSplit.CombineVerified(shards.Take(2), threshold, commitments)));

        var rotation = Fixtures.Root.GetProperty("rotation");
        foreach (var (name, rootName) in new[] { ("old_split", "old_root"), ("new_split", "new_root") })
        {
            var split = rotation.GetProperty(name);
            var rotationShards = Fixtures.HexBytesList(split.GetProperty("shards"));
            var rotationMetadata = split.GetProperty("metadata");
            var rotationCommitments = rotationMetadata.GetProperty("commitments").EnumerateArray()
                .Select(item => item.GetString()!).ToArray();
            var expected = Fixtures.Hex(rotation, rootName);
            Assert.Equal(
                expected,
                Bytes.BytesToHex(ShamirSplit.Combine(rotationShards.Take(2), rotationMetadata.GetProperty("k").GetInt32())));
            Assert.Equal(
                expected,
                Bytes.BytesToHex(ShamirSplit.CombineVerified(
                    rotationShards.Take(2),
                    rotationMetadata.GetProperty("k").GetInt32(),
                    rotationCommitments)));
        }
    }

    [Fact]
    public void AllThresholdSubsetsAndOrderIndependenceMatchReference()
    {
        var secret = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var split = ShamirSplit.Split(secret, 3, 5);
        Assert.Equal(3, split.K);
        Assert.Equal(5, split.N);
        Assert.Equal(1, split.Version);
        Assert.Equal(5, split.Shards.Count);
        Assert.Equal(5, split.Commitments.Count);
        for (var i = 0; i < split.Shards.Count; i++)
        {
            Assert.Equal(33, split.Shards[i].Length);
            Assert.Equal((byte)(i + 1), split.Shards[i][0]);
        }

        for (var a = 0; a < 5; a++)
        {
            for (var b = a + 1; b < 5; b++)
            {
                for (var c = b + 1; c < 5; c++)
                {
                    var subset = new[] { split.Shards[a], split.Shards[b], split.Shards[c] };
                    Assert.Equal(secret, ShamirSplit.Combine(subset, 3));
                }
            }
        }

        Assert.Equal(secret, ShamirSplit.Combine(split.Shards, 3));
        Assert.Equal(secret, ShamirSplit.Combine(split.Shards.Take(4), 3));

        var secret2 = "order-independent"u8.ToArray();
        var split2 = ShamirSplit.Split(secret2, 2, 4);
        var reversed = split2.Shards.Reverse().ToArray();
        Assert.Equal(secret2, ShamirSplit.Combine(reversed, 2));
        Assert.Equal(secret2, ShamirSplit.Combine(reversed.Skip(1).Take(2), 2));

        var secret3 = "k1-secret"u8.ToArray();
        var split1 = ShamirSplit.Split(secret3, 1, 3);
        foreach (var shard in split1.Shards)
        {
            Assert.Equal(secret3, ShamirSplit.Combine([shard], 1));
        }

        var splitAll = ShamirSplit.Split(secret3, 4, 4);
        Assert.Equal(secret3, ShamirSplit.Combine(splitAll.Shards, 4));

        var secret4 = "fresh-coefficients"u8.ToArray();
        var first = ShamirSplit.Split(secret4, 2, 3);
        var second = ShamirSplit.Split(secret4, 2, 3);
        Assert.NotEqual(first.Shards[0], second.Shards[0]);
        Assert.Equal(secret4, ShamirSplit.Combine(first.Shards.Take(2), 2));
        Assert.Equal(secret4, ShamirSplit.Combine(second.Shards.Take(2), 2));

        Assert.Equal([1, 2, 3, 4, 5], split.Shards.Select(shard => (int)shard[0]).ToArray());
        Assert.True(split.Shards.Select(shard => Convert.ToHexString(shard[1..])).Distinct().Count() > 1);
    }

    [Fact]
    public void SplitRefusalsMatchReference()
    {
        Assert.Equal(
            "secret must not be empty",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Split([], 2, 3)).Message);
        foreach (var (threshold, shares) in new[] { (0, 3), (4, 3), (256, 256), (1, 256), (1, 0), (0, 0) })
        {
            var error = Assert.Throws<ShamirValidationException>(() => ShamirSplit.Split("secret"u8.ToArray(), threshold, shares));
            Assert.Equal("invalid parameters: require 1 <= threshold <= shares <= 255", error.Message);
            Assert.IsAssignableFrom<ShamirException>(error);
        }

        Assert.Equal(255, ShamirSplit.MaxShares);
        Assert.Equal(0x11b, ShamirSplit.GfPoly);
        Assert.Equal("bubble-shamir-v1|", ShamirSplit.CommitmentDomain);
    }

    [Fact]
    public void CombineRefusalsMatchReference()
    {
        var secret = "combine-refusals"u8.ToArray();
        var split = ShamirSplit.Split(secret, 3, 5);
        var shards = split.Shards;

        Assert.Equal(
            "need at least 3 shards to reconstruct, got 2",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(shards.Take(2), 3)).Message);

        var duplicate = shards.Take(3).Concat([shards[0]]).ToArray();
        Assert.Contains(
            "duplicate x-coordinate",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(duplicate, 3)).Message);

        var zeroShard = (byte[])shards[0].Clone();
        zeroShard[0] = 0;
        var withZero = new[] { shards[0], shards[1], zeroShard };
        Assert.Contains(
            "x-coordinate 0",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(withZero, 3)).Message);

        var tooShort = new[] { shards[0], shards[1], new byte[] { 9 } };
        Assert.Contains(
            "too short",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(tooShort, 3)).Message);

        var shortPayload = (byte[])shards[2].Clone();
        Array.Resize(ref shortPayload, shortPayload.Length - 1);
        var inconsistent = new[] { shards[0], shards[1], shortPayload };
        Assert.Contains(
            "inconsistent shard sizes",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(inconsistent, 3)).Message);

        Assert.Equal(
            "threshold must be between 1 and 255",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(shards.Take(3), 0)).Message);

        var tooMany = Enumerable.Range(0, 256).Select(_ => new byte[] { 1, 2 }).ToArray();
        Assert.Contains(
            "too many shards supplied: 256 > 255",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(tooMany, 3)).Message);

        var tampered = (byte[])shards[0].Clone();
        tampered[^1] ^= 0x01;
        var combined = ShamirSplit.Combine(new[] { tampered, shards[1], shards[2] }, 3);
        Assert.NotEqual(secret, combined);

        Assert.Equal(
            "shards must be a sequence of shard byte strings",
            Assert.Throws<ShamirValidationException>(() => ShamirSplit.Combine(null!, 3)).Message);
    }

    [Fact]
    public void CommitmentAndVerifiedCombineMatchReference()
    {
        var secret = "commitment-bound"u8.ToArray();
        var split = ShamirSplit.Split(secret, 2, 4);
        var shards = split.Shards;
        var commitments = split.Commitments;

        var plainSha = Bytes.BytesToHex(SHA256.HashData(shards[0]));
        Assert.Equal(commitments[0], ShamirSplit.Commitment(shards[0]));
        Assert.NotEqual(plainSha, ShamirSplit.Commitment(shards[0]));
        Assert.Equal(64, commitments[0].Length);
        var domainPreimage = Bytes.ConcatBytes(Bytes.Utf8("bubble-shamir-v1|"), shards[0]);
        Assert.Equal(Bytes.BytesToHex(SHA256.HashData(domainPreimage)), ShamirSplit.Commitment(shards[0]));

        Assert.True(ShamirSplit.VerifyCommitment(shards[0], commitments[0]));
        Assert.True(ShamirSplit.VerifyCommitment(shards[0], commitments[0].ToUpperInvariant()));
        var tampered = (byte[])shards[0].Clone();
        tampered[1] ^= 0x80;
        Assert.False(ShamirSplit.VerifyCommitment(tampered, commitments[0]));
        Assert.False(ShamirSplit.VerifyCommitment(shards[0], new string('0', 64)));
        Assert.False(ShamirSplit.VerifyCommitment(shards[0], null));
        Assert.False(ShamirSplit.VerifyCommitment(shards[0], "not-hex"));

        Assert.Equal(secret, ShamirSplit.CombineVerified(shards.Take(2), 2, commitments));

        var tamperedShard = (byte[])shards[0].Clone();
        tamperedShard[^1] ^= 0x01;
        var mismatch = Assert.Throws<ShamirValidationException>(() =>
            ShamirSplit.CombineVerified([tamperedShard, shards[1]], 2, commitments));
        Assert.Equal("commitment mismatch for shard 1", mismatch.Message);

        var shifted = new[] { commitments[1], commitments[0], commitments[2], commitments[3] };
        var shiftedError = Assert.Throws<ShamirValidationException>(() =>
            ShamirSplit.CombineVerified(shards.Skip(1).Take(2), 2, shifted));
        Assert.Equal("commitment mismatch for shard 2", shiftedError.Message);

        Assert.Contains(
            "no matching commitment",
            Assert.Throws<ShamirValidationException>(() =>
                ShamirSplit.CombineVerified(shards.Take(2), 2, commitments.Take(1))).Message);
        Assert.Equal(
            "commitments must not be empty",
            Assert.Throws<ShamirValidationException>(() =>
                ShamirSplit.CombineVerified(shards.Take(2), 2, Array.Empty<string>())).Message);
        Assert.Equal(
            "commitments must be a sequence of hex digests",
            Assert.Throws<ShamirValidationException>(() =>
                ShamirSplit.CombineVerified(shards.Take(2), 2, null)).Message);
    }
}
