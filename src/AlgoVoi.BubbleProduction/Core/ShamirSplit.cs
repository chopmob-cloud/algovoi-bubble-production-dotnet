using System.Security.Cryptography;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Base refusal for Shamir splitting and recombination failures.</summary>
public class ShamirException : Exception
{
    public ShamirException(string message) : base(message)
    {
    }
}

/// <summary>Raised when parameters, shards or commitments fail validation.</summary>
public sealed class ShamirValidationException : ShamirException
{
    public ShamirValidationException(string message) : base(message)
    {
    }
}

/// <summary>Output of <see cref="ShamirSplit.Split"/>.</summary>
public sealed class ShamirSplitResult
{
    internal ShamirSplitResult(IReadOnlyList<byte[]> shards, IReadOnlyList<string> commitments, int n, int k, int version)
    {
        Shards = shards;
        Commitments = commitments;
        N = n;
        K = k;
        Version = version;
    }

    /// <summary>Generated shards (<c>x || payload</c>).</summary>
    public IReadOnlyList<byte[]> Shards { get; }

    /// <summary>Hex commitments, one per shard.</summary>
    public IReadOnlyList<string> Commitments { get; }

    /// <summary>Total shard count.</summary>
    public int N { get; }

    /// <summary>Reconstruction threshold.</summary>
    public int K { get; }

    /// <summary>Format version (1).</summary>
    public int Version { get; }
}

/// <summary>
/// Shamir threshold secret sharing over GF(256) with the AES polynomial
/// 0x11b. Every shard is a single byte x-coordinate (1..255) followed by one
/// y byte per secret byte.
/// </summary>
public static class ShamirSplit
{
    /// <summary>AES polynomial: x^8 + x^4 + x^3 + x + 1.</summary>
    public const int GfPoly = 0x11b;

    /// <summary>Maximum shards / x-coordinate ceiling.</summary>
    public const int MaxShares = 255;

    /// <summary>Commitment domain separator.</summary>
    public const string CommitmentDomain = "bubble-shamir-v1|";

    /// <summary>Shamir-splits <paramref name="secret"/> into <paramref name="shares"/> shards with <paramref name="threshold"/>.</summary>
    public static ShamirSplitResult Split(byte[] secret, int threshold, int shares)
    {
        if (secret is null)
        {
            throw new ShamirValidationException("secret must be bytes");
        }

        if (secret.Length == 0)
        {
            throw new ShamirValidationException("secret must not be empty");
        }

        if (!(1 <= threshold && threshold <= shares && shares <= MaxShares))
        {
            throw new ShamirValidationException(
                $"invalid parameters: require 1 <= threshold <= shares <= {MaxShares}");
        }

        var coeffsPerByte = new byte[secret.Length][];
        for (var i = 0; i < secret.Length; i++)
        {
            var coeffs = new byte[threshold];
            coeffs[0] = secret[i];
            if (threshold > 1)
            {
                var random = RandomNumberGenerator.GetBytes(threshold - 1);
                Buffer.BlockCopy(random, 0, coeffs, 1, random.Length);
            }

            coeffsPerByte[i] = coeffs;
        }

        var shardList = new byte[shares][];
        for (var x = 1; x <= shares; x++)
        {
            var xByte = (byte)x;
            var shard = new byte[1 + secret.Length];
            shard[0] = xByte;
            for (var i = 0; i < coeffsPerByte.Length; i++)
            {
                var coeffs = coeffsPerByte[i];
                var y = coeffs[^1];
                for (var k = coeffs.Length - 2; k >= 0; k--)
                {
                    y = (byte)(GfMul(y, xByte) ^ coeffs[k]);
                }

                shard[i + 1] = y;
            }

            shardList[x - 1] = shard;
        }

        var commitments = new string[shardList.Length];
        for (var i = 0; i < shardList.Length; i++)
        {
            commitments[i] = Commitment(shardList[i]);
        }

        return new ShamirSplitResult(shardList, commitments, shares, threshold, 1);
    }

    /// <summary>Reconstructs the secret from at least <paramref name="threshold"/> shards.</summary>
    public static byte[] Combine(IEnumerable<byte[]> shards, int threshold)
    {
        var parsed = ParseShards(shards, threshold);
        return Interpolate(parsed.Xs, parsed.Payloads);
    }

    /// <summary>Returns the domain-separated SHA-256 hex commitment for a shard.</summary>
    public static string Commitment(byte[] shard)
    {
        if (shard is null)
        {
            throw new ShamirValidationException("shard must be bytes");
        }

        var preimage = Bytes.ConcatBytes(Bytes.Utf8(CommitmentDomain), shard);
        return Bytes.BytesToHex(SHA256.HashData(preimage));
    }

    /// <summary>Constant-time check that <paramref name="expected"/> matches the shard commitment.</summary>
    public static bool VerifyCommitment(byte[] shard, string? expected)
    {
        if (shard is null)
        {
            throw new ShamirValidationException("shard must be bytes");
        }

        if (expected is null)
        {
            return false;
        }

        var computed = Commitment(shard);
        return Bytes.ConstantTimeEqual(Bytes.Utf8(computed), Bytes.Utf8(expected.ToLowerInvariant()));
    }

    /// <summary>Refuses any shard whose commitment does not match, then reconstructs.</summary>
    public static byte[] CombineVerified(IEnumerable<byte[]> shards, int threshold, IEnumerable<string>? commitments)
    {
        var parsed = ParseShards(shards, threshold);
        if (commitments is null)
        {
            throw new ShamirValidationException("commitments must be a sequence of hex digests");
        }

        List<string> commitmentList;
        try
        {
            commitmentList = [.. commitments];
        }
        catch (Exception ex)
        {
            throw new ShamirValidationException($"commitments must be iterable: {ex.Message}");
        }

        if (commitmentList.Count == 0)
        {
            throw new ShamirValidationException("commitments must not be empty");
        }

        for (var i = 0; i < parsed.Raws.Count; i++)
        {
            var raw = parsed.Raws[i];
            var x = parsed.Xs[i];
            if (x > commitmentList.Count)
            {
                throw new ShamirValidationException(
                    $"shard {x} has no matching commitment at index {x - 1}");
            }

            var expected = commitmentList[x - 1];
            if (expected is null ||
                !Bytes.ConstantTimeEqual(Bytes.Utf8(Commitment(raw)), Bytes.Utf8(expected.ToLowerInvariant())))
            {
                throw new ShamirValidationException($"commitment mismatch for shard {x}");
            }
        }

        return Interpolate(parsed.Xs, parsed.Payloads);
    }

    private static byte GfMul(byte a, byte b)
    {
        var result = 0;
        var left = (int)a & 0xff;
        var right = (int)b & 0xff;
        while (right != 0)
        {
            if ((right & 1) != 0)
            {
                result ^= left;
            }

            left <<= 1;
            if ((left & 0x100) != 0)
            {
                left ^= GfPoly;
            }

            right >>= 1;
        }

        return (byte)(result & 0xff);
    }

    private static byte GfPow(byte a, int exponent)
    {
        var result = (byte)1;
        var @base = a;
        var exp = exponent;
        while (exp != 0)
        {
            if ((exp & 1) != 0)
            {
                result = GfMul(result, @base);
            }

            @base = GfMul(@base, @base);
            exp >>= 1;
        }

        return result;
    }

    private static byte GfInv(byte a)
    {
        if (a == 0)
        {
            throw new ShamirValidationException("inverse of 0 does not exist");
        }

        return GfPow(a, 254);
    }

    private sealed class ParsedShards
    {
        public List<byte[]> Raws { get; } = [];
        public List<byte> Xs { get; } = [];
        public List<byte[]> Payloads { get; } = [];
    }

    private static ParsedShards ParseShards(IEnumerable<byte[]>? shards, int threshold)
    {
        if (threshold < 1 || threshold > MaxShares)
        {
            throw new ShamirValidationException($"threshold must be between 1 and {MaxShares}");
        }

        if (shards is null)
        {
            throw new ShamirValidationException("shards must be a sequence of shard byte strings");
        }

        List<byte[]> rawList;
        try
        {
            rawList = [.. shards];
        }
        catch (Exception ex)
        {
            throw new ShamirValidationException($"shards must be an iterable: {ex.Message}");
        }

        if (rawList.Count < threshold)
        {
            throw new ShamirValidationException(
                $"need at least {threshold} shards to reconstruct, got {rawList.Count}");
        }

        if (rawList.Count > MaxShares)
        {
            throw new ShamirValidationException(
                $"too many shards supplied: {rawList.Count} > {MaxShares}");
        }

        var parsed = new ParsedShards();
        var seen = new bool[256];
        int? shareLength = null;
        foreach (var raw in rawList)
        {
            if (raw is null)
            {
                throw new ShamirValidationException("shard must be bytes");
            }

            if (raw.Length < 2)
            {
                throw new ShamirValidationException("shard too short: expected x byte plus payload");
            }

            var x = raw[0];
            if (x == 0)
            {
                throw new ShamirValidationException("shard x-coordinate 0 is reserved and refused");
            }

            if (seen[x])
            {
                throw new ShamirValidationException("duplicate x-coordinate in provided shards");
            }

            seen[x] = true;
            var payload = raw[1..];
            if (shareLength is null)
            {
                shareLength = payload.Length;
            }
            else if (payload.Length != shareLength)
            {
                throw new ShamirValidationException("inconsistent shard sizes");
            }

            parsed.Raws.Add((byte[])raw.Clone());
            parsed.Xs.Add(x);
            parsed.Payloads.Add(payload);
        }

        return parsed;
    }

    private static byte[] Interpolate(List<byte> xs, List<byte[]> payloads)
    {
        var shareLength = payloads[0].Length;
        var output = new byte[shareLength];
        for (var index = 0; index < shareLength; index++)
        {
            byte secretByte = 0;
            for (var i = 0; i < xs.Count; i++)
            {
                byte numerator = 1;
                byte denominator = 1;
                for (var j = 0; j < xs.Count; j++)
                {
                    if (i == j)
                    {
                        continue;
                    }

                    numerator = GfMul(numerator, xs[j]);
                    denominator = GfMul(denominator, (byte)(xs[i] ^ xs[j]));
                }

                var lagrange = GfMul(numerator, GfInv(denominator));
                secretByte ^= GfMul(payloads[i][index], lagrange);
            }

            output[index] = secretByte;
        }

        return output;
    }
}
