using System.Globalization;
using System.Security.Cryptography;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Classification of a root-custody refusal.</summary>
public enum CustodyErrorKind
{
    /// <summary>Invalid custody metadata or shards.</summary>
    Validation,
    /// <summary>Use of a closed root-custody context.</summary>
    Closed,
    /// <summary>Bubble life refusal surfaced by the custody context.</summary>
    Life,
    /// <summary>Era-KDF refusal surfaced by the custody context.</summary>
    Kdf,
}

/// <summary>Raised when threshold root custody refuses its input.</summary>
public sealed class CustodyException : Exception
{
    public CustodyException(CustodyErrorKind kind, string message) : base(message)
    {
        Kind = kind;
    }

    /// <summary>The refusal class.</summary>
    public CustodyErrorKind Kind { get; }

    /// <summary>Returns the refusal message.</summary>
    public string MessageText => Message;
}

/// <summary>The validated root-custody metadata.</summary>
public sealed class CustodyMetadata
{
    /// <summary>Format version (must be 1).</summary>
    public long Version { get; set; } = EraCustody.CustodyVersion;

    /// <summary>Reconstruction threshold.</summary>
    public int K { get; set; }

    /// <summary>Total shares.</summary>
    public int N { get; set; }

    /// <summary>Hex commitments, one per shard.</summary>
    public IReadOnlyList<string> Commitments { get; set; } = [];

    /// <summary>Hex root commitment.</summary>
    public string RootCommitment { get; set; } = string.Empty;
}

/// <summary>Output of <see cref="EraCustody.SplitRoot"/>.</summary>
public sealed class SplitRootResult
{
    internal SplitRootResult(
        IReadOnlyList<byte[]> shards,
        IReadOnlyList<string> commitments,
        int k,
        int n,
        long version,
        string rootCommitment,
        CustodyMetadata metadata)
    {
        Shards = shards;
        Commitments = commitments;
        K = k;
        N = n;
        Version = version;
        RootCommitment = rootCommitment;
        Metadata = metadata;
    }

    /// <summary>Generated shards.</summary>
    public IReadOnlyList<byte[]> Shards { get; }

    /// <summary>Hex commitments, one per shard.</summary>
    public IReadOnlyList<string> Commitments { get; }

    /// <summary>Reconstruction threshold.</summary>
    public int K { get; }

    /// <summary>Total shares.</summary>
    public int N { get; }

    /// <summary>Metadata format version.</summary>
    public long Version { get; }

    /// <summary>Hex root commitment.</summary>
    public string RootCommitment { get; }

    /// <summary>Validated metadata.</summary>
    public CustodyMetadata Metadata { get; }
}

/// <summary>
/// Threshold root custody ported from bubble <c>core/era_custody</c>. A
/// 32-byte era root seed is split into k-of-n shards and reconstructed only
/// inside a short-lived custody context.
/// </summary>
public static class EraCustody
{
    /// <summary>Root seed length in bytes.</summary>
    public const int CustodySeedLen = 32;

    /// <summary>Custody metadata format version.</summary>
    public const long CustodyVersion = 1;

    /// <summary>Domain separator for the root commitment.</summary>
    public const string CustodyRootDomain = "bubble-era-root-v1|";

    /// <summary>Minimum threshold/shares.</summary>
    public const int CustodyMinShares = 1;

    /// <summary>Maximum shares.</summary>
    public const int CustodyMaxShares = 255;

    private static readonly string[] RequiredMetadataKeys =
        ["version", "k", "n", "commitments", "root_commitment"];

    private static bool IsHex64(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAsciiHexDigit(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

    private static bool TryIntFromValue(CanonValue value, out long number)
    {
        switch (value.Kind)
        {
            case CanonKind.Int:
                number = value.IntValue;
                return true;
            case CanonKind.BigInt:
                if (value.BigIntValue >= long.MinValue && value.BigIntValue <= long.MaxValue)
                {
                    number = (long)value.BigIntValue;
                    return true;
                }

                break;
        }

        number = 0;
        return false;
    }

    private static byte[] RootCommitmentBytes(byte[] seed, long version, int k, int n)
    {
        var header = new[] { (byte)version, (byte)k, (byte)n };
        var preimage = Bytes.ConcatBytes(Bytes.Utf8(CustodyRootDomain), header, seed);
        return SHA256.HashData(preimage);
    }

    private static CustodyMetadata ValidateRaw(
        long version,
        long kValue,
        long nValue,
        IReadOnlyList<string> commitments,
        string? rootCommitment)
    {
        if (version != CustodyVersion)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                $"unsupported custody version: {version.ToString(CultureInfo.InvariantCulture)}");
        }

        if (!(CustodyMinShares <= kValue && kValue <= nValue && nValue <= CustodyMaxShares))
        {
            throw new CustodyException(CustodyErrorKind.Validation, "metadata k/n out of range");
        }

        if (commitments.Count == 0)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata commitments must be a non-empty list");
        }

        if (commitments.Count != nValue)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata commitments length must equal n");
        }

        foreach (var commitment in commitments)
        {
            if (!IsHex64(commitment))
            {
                throw new CustodyException(
                    CustodyErrorKind.Validation,
                    "metadata commitments must be 64-character hex strings");
            }
        }

        if (!IsHex64(rootCommitment))
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata root_commitment must be a 64-character hex string");
        }

        return new CustodyMetadata
        {
            Version = version,
            K = checked((int)kValue),
            N = checked((int)nValue),
            Commitments = commitments.ToArray(),
            RootCommitment = rootCommitment!,
        };
    }

    /// <summary>Validates a custody metadata struct.</summary>
    public static CustodyMetadata ValidateMetadata(CustodyMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return ValidateRaw(
            metadata.Version,
            metadata.K,
            metadata.N,
            metadata.Commitments ?? [],
            metadata.RootCommitment);
    }

    /// <summary>Validates the JSON-object metadata shape used by Python/Go fixtures.</summary>
    public static CustodyMetadata ValidateMetadataObject(CanonValue obj)
    {
        ArgumentNullException.ThrowIfNull(obj);
        if (obj.Kind != CanonKind.Object)
        {
            throw new CustodyException(CustodyErrorKind.Validation, "metadata must be a dict");
        }

        var missing = RequiredMetadataKeys
            .Where(key => !obj.ObjectValue.ContainsKey(key))
            .ToArray();
        if (missing.Length > 0)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                $"metadata missing keys: [{string.Join(", ", missing)}]");
        }

        var versionValue = obj.ObjectValue["version"];
        var kValue = obj.ObjectValue["k"];
        var nValue = obj.ObjectValue["n"];
        if (!TryIntFromValue(versionValue, out var version) ||
            !TryIntFromValue(kValue, out var k) ||
            !TryIntFromValue(nValue, out var n))
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata version, k and n must be integers");
        }

        var commitmentsValue = obj.ObjectValue["commitments"];
        if (commitmentsValue.Kind != CanonKind.Array)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata commitments must be a non-empty list");
        }

        var commitments = new List<string>();
        foreach (var item in commitmentsValue.ArrayValue)
        {
            if (item.Kind != CanonKind.String)
            {
                throw new CustodyException(
                    CustodyErrorKind.Validation,
                    "metadata commitments must be 64-character hex strings");
            }

            commitments.Add(item.StringValue);
        }

        var rootValue = obj.ObjectValue["root_commitment"];
        if (rootValue.Kind != CanonKind.String)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata root_commitment must be a 64-character hex string");
        }

        return ValidateRaw(version, k, n, commitments, rootValue.StringValue);
    }

    /// <summary>Splits a 32-byte root seed.</summary>
    public static SplitRootResult SplitRoot(byte[] seed, long threshold, long shares)
    {
        if (seed is null || seed.Length != CustodySeedLen)
        {
            throw new CustodyException(CustodyErrorKind.Validation, "seed must be exactly 32 bytes");
        }

        if (!(CustodyMinShares <= threshold && threshold <= shares && shares <= CustodyMaxShares))
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "require 1 <= threshold <= shares <= 255");
        }

        ShamirSplitResult parts;
        try
        {
            parts = ShamirSplit.Split(seed, (int)threshold, (int)shares);
        }
        catch (ShamirException ex)
        {
            throw new CustodyException(CustodyErrorKind.Validation, ex.Message);
        }

        var commitment = RootCommitmentBytes(seed, CustodyVersion, (int)threshold, (int)shares);
        var rootCommitment = Bytes.BytesToHex(commitment);
        var metadata = new CustodyMetadata
        {
            Version = CustodyVersion,
            K = (int)threshold,
            N = (int)shares,
            Commitments = parts.Commitments.ToArray(),
            RootCommitment = rootCommitment,
        };
        return new SplitRootResult(
            parts.Shards,
            parts.Commitments,
            (int)threshold,
            (int)shares,
            CustodyVersion,
            rootCommitment,
            metadata);
    }

    /// <summary>Reconstructs and checks the 32-byte root.</summary>
    public static byte[] ReconstructRoot(IEnumerable<byte[]> shards, CustodyMetadata metadata)
    {
        var meta = ValidateMetadata(metadata);
        byte[] raw;
        try
        {
            raw = ShamirSplit.CombineVerified(shards, meta.K, meta.Commitments);
        }
        catch (ShamirException ex)
        {
            throw new CustodyException(CustodyErrorKind.Validation, ex.Message);
        }
        catch (Exception ex)
        {
            throw new CustodyException(CustodyErrorKind.Validation, ex.Message);
        }

        if (raw.Length != CustodySeedLen)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "reconstructed seed has the wrong length");
        }

        var commitment = RootCommitmentBytes(raw, meta.Version, meta.K, meta.N);
        byte[] expected;
        try
        {
            expected = Bytes.HexToBytes(meta.RootCommitment.ToLowerInvariant());
        }
        catch (BytesException)
        {
            throw new CustodyException(
                CustodyErrorKind.Validation,
                "metadata root_commitment must be a 64-character hex string");
        }

        if (!Bytes.ConstantTimeEqual(commitment, expected))
        {
            throw new CustodyException(CustodyErrorKind.Validation, "root commitment mismatch");
        }

        return raw;
    }

    /// <summary>Runs <paramref name="callback"/> inside an open custody context.</summary>
    public static T WithCustody<T>(
        IEnumerable<byte[]> shards,
        CustodyMetadata metadata,
        Func<RootCustody, T> callback)
    {
        ArgumentNullException.ThrowIfNull(callback);
        var custody = new RootCustody(shards, metadata);
        custody.Enter();
        try
        {
            return callback(custody);
        }
        finally
        {
            custody.Exit();
        }
    }

    /// <summary>Seals under shares; refused in v1.0.0 because the derived key is reproducible.</summary>
    public static byte[] SealWithShares(
        byte[] plaintext,
        IEnumerable<byte[]> shards,
        CustodyMetadata metadata,
        long era,
        byte[] habitat) =>
        WithCustody(shards, metadata, custody => custody.Seal(plaintext, era, habitat));

    /// <summary>Opens a blob using a root-derived epoch key from shares.</summary>
    public static byte[] OpenWithShares(
        byte[] blob,
        IEnumerable<byte[]> shards,
        CustodyMetadata metadata,
        long era,
        byte[] habitat) =>
        WithCustody(shards, metadata, custody => custody.Open(blob, era, habitat));
}

/// <summary>A short-lived root reconstruction context.</summary>
public sealed class RootCustody
{
    private readonly List<byte[]> _shards;
    private readonly CustodyMetadata _metadata;
    private byte[]? _buffer;
    private bool _active;
    private bool _closed;

    /// <summary>Stores shards and metadata; <see cref="Enter"/> reconstructs.</summary>
    public RootCustody(IEnumerable<byte[]> shards, CustodyMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(shards);
        _shards = shards.Select(shard => shard?.ToArray() ?? throw new ArgumentNullException(nameof(shards))).ToList();
        _metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));
    }

    /// <summary>Whether the context is currently open.</summary>
    public bool Active => _active;

    /// <summary>Whether the context has been closed permanently.</summary>
    public bool Closed => _closed;

    /// <summary>Opens the custody context and reconstructs the root.</summary>
    public void Enter()
    {
        if (_closed || _active)
        {
            throw new CustodyException(
                CustodyErrorKind.Closed,
                "custody context is closed or already active");
        }

        _active = true;
        try
        {
            _buffer = EraCustody.ReconstructRoot(_shards, _metadata);
        }
        catch
        {
            _active = false;
            _closed = true;
            _buffer = null;
            throw;
        }
    }

    /// <summary>Wipes and closes the context.</summary>
    public void Exit()
    {
        if (_buffer is not null)
        {
            Bytes.Zeroize(_buffer);
        }

        _active = false;
        _closed = true;
    }

    private byte[] RequireOpen()
    {
        if (_closed || !_active || _buffer is null)
        {
            throw new CustodyException(CustodyErrorKind.Closed, "custody context is not open");
        }

        return _buffer;
    }

    /// <summary>Returns the root-derived key for an epoch.</summary>
    public byte[] KeyAt(long era)
    {
        var root = RequireOpen();
        try
        {
            return BubbleLife.KeyAt(root, era);
        }
        catch (LifeException ex)
        {
            throw new CustodyException(CustodyErrorKind.Life, ex.Message);
        }
    }

    /// <summary>Derives an era key under the open root.</summary>
    public byte[] DeriveEraKey(
        string suiteId,
        long era,
        byte[] habitatDigest,
        byte[] mlkemCtDigest,
        string purpose)
    {
        var root = RequireOpen();
        try
        {
            return EraKdf.DeriveEraKey(root, suiteId, era, habitatDigest, mlkemCtDigest, purpose);
        }
        catch (KdfException ex)
        {
            throw new CustodyException(CustodyErrorKind.Kdf, ex.Message);
        }
    }

    /// <summary>Sealing under a root-derived key is refused in v1.0.0.</summary>
    public byte[] Seal(byte[] plaintext, long era, byte[] habitat)
    {
        _ = RequireOpen();
        _ = plaintext;
        _ = era;
        _ = habitat;
        throw new CustodyException(
            CustodyErrorKind.Validation,
            "sealing under a root-derived key was removed in v1.0.0 (updated 2026-12-22); use EpochStore.create() and bubble_life.seal()");
    }

    /// <summary>Opens a blob using a root-derived epoch key.</summary>
    public byte[] Open(byte[] blob, long era, byte[] habitat)
    {
        var key = KeyAt(era);
        try
        {
            return BubbleLife.Open(key, blob, era, habitat);
        }
        catch (LifeException ex)
        {
            throw new CustodyException(CustodyErrorKind.Life, ex.Message);
        }
    }

    /// <summary>Redacted diagnostic representation.</summary>
    public override string ToString() =>
        $"RootCustody(active={(_active ? "true" : "false")}, closed={(_closed ? "true" : "false")}, root=<redacted>)";
}
