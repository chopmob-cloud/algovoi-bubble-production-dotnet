using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when a seal record or vault-key input is malformed.</summary>
public sealed class EraVerifyException : Exception
{
    public EraVerifyException(string message) : base(message)
    {
    }
}

/// <summary>A validated seal record.</summary>
public sealed class ParsedRecord
{
    internal ParsedRecord(long era, long epoch, byte[] habitat, byte[] blob, string expected)
    {
        Era = era;
        Epoch = epoch;
        Habitat = habitat;
        Blob = blob;
        Expected = expected;
    }

    /// <summary>Era number.</summary>
    public long Era { get; }

    /// <summary>Epoch number.</summary>
    public long Epoch { get; }

    /// <summary>Habitat digest bytes.</summary>
    public byte[] Habitat { get; }

    /// <summary>Sealed blob bytes.</summary>
    public byte[] Blob { get; }

    /// <summary>Lower-case expected plaintext digest.</summary>
    public string Expected { get; }
}

/// <summary>The status of a seal verification.</summary>
public sealed class VerifyResult
{
    internal VerifyResult(string status, string reason, long era)
    {
        Status = status;
        Reason = reason;
        Era = era;
    }

    /// <summary><c>OPENED</c> or <c>REFUSED</c>.</summary>
    public string Status { get; }

    /// <summary>Human-readable reason.</summary>
    public string Reason { get; }

    /// <summary>Era number.</summary>
    public long Era { get; }
}

/// <summary>A named lifecycle check.</summary>
public sealed class DemoCheck
{
    internal DemoCheck(string label, bool ok)
    {
        Label = label;
        Ok = ok;
    }

    /// <summary>Check label.</summary>
    public string Label { get; }

    /// <summary>Whether the check passed.</summary>
    public bool Ok { get; }
}

/// <summary>The four lifecycle checks captured by <see cref="EraVerify.RunDemo"/>.</summary>
public sealed class DemoResult
{
    internal DemoResult(
        CanonValue record,
        VerifyResult before,
        long[] destroyed,
        VerifyResult after,
        IReadOnlyList<DemoCheck> checks)
    {
        Record = record;
        Before = before;
        Destroyed = destroyed;
        After = after;
        Checks = checks;
    }

    /// <summary>Generated seal record.</summary>
    public CanonValue Record { get; }

    /// <summary>Verification before shredding.</summary>
    public VerifyResult Before { get; }

    /// <summary>Eras destroyed by the shred.</summary>
    public long[] Destroyed { get; }

    /// <summary>Verification after shredding.</summary>
    public VerifyResult After { get; }

    /// <summary>Named lifecycle checks.</summary>
    public IReadOnlyList<DemoCheck> Checks { get; }
}

/// <summary>
/// Era verify front door ported from bubble <c>core/era_verify</c>.
/// Seal under an era key held in an <see cref="EpochStore"/>, open while the
/// era is present, shred the era, and refuse the same seal afterwards.
/// </summary>
public static class EraVerify
{
    /// <summary>Seal record format identifier.</summary>
    public const string Format = "bubble-era-seal-v1";

    /// <summary>Seal record format identifier (reference constant alias).</summary>
    public const string EraVerifyFormat = Format;

    /// <summary>Demo era used by the lifecycle checks.</summary>
    public const long DemoEra = 7;

    /// <summary>Demo era used by the lifecycle checks (reference constant alias).</summary>
    public const long EraDemoEra = DemoEra;

    /// <summary>Demo plaintext sealed under era 7.</summary>
    public const string DemoMessageText =
        "this message is sealed under era 7 and dies when era 7 is shredded";

    /// <summary>Demo plaintext bytes sealed under era 7.</summary>
    public static readonly byte[] DemoMessage = Bytes.Utf8(DemoMessageText);

    /// <summary>Demo plaintext bytes sealed under era 7 (reference constant alias).</summary>
    public static readonly byte[] EraDemoMessage = DemoMessage;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Returns the demo vault key derived from the reference domain string.</summary>
    public static byte[] DemoVaultKey() =>
        SHA256.HashData(Bytes.Utf8("bubble-era-verify-demo-vault-key"));

    /// <summary>Returns the demo vault key (reference function alias).</summary>
    public static byte[] EraDemoVaultKey() => DemoVaultKey();

    /// <summary>Returns the demo SEPOLIA habitat digest.</summary>
    public static byte[] DemoHabitat() =>
        ChainContext.MakeHabitatDigestEvm(11_155_111, "sepolia");

    /// <summary>Returns the demo SEPOLIA habitat digest (reference function alias).</summary>
    public static byte[] EraDemoHabitat() => DemoHabitat();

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

    private static bool IsAsciiHexDigit(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

    private static bool IsHexEven(CanonValue? value, int length, out string text)
    {
        text = string.Empty;
        if (value is null || value.Kind != CanonKind.String)
        {
            return false;
        }

        var candidate = value.StringValue;
        if (candidate.Length == 0 || candidate.Length % 2 != 0)
        {
            return false;
        }

        if (length != 0 && candidate.Length != length)
        {
            return false;
        }

        foreach (var c in candidate)
        {
            if (!IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        text = candidate;
        return true;
    }

    private static long CheckEraValue(string name, CanonValue? value)
    {
        if (value is null || !TryIntFromValue(value, out var number))
        {
            throw new EraVerifyException($"{name} must be an integer");
        }

        if (number < 1 || number > BubbleLife.LifeMaxEpoch)
        {
            throw new EraVerifyException(
                $"{name} must be in [1, {BubbleLife.LifeMaxEpoch.ToString(CultureInfo.InvariantCulture)}]");
        }

        return number;
    }

    private static byte[] DecodeBase64Strict(string text)
    {
        if (text.Length == 0 || text.Length % 4 != 0)
        {
            throw new EraVerifyException("blob must be valid base64");
        }

        foreach (var c in text)
        {
            var allowed =
                (c >= '0' && c <= '9') ||
                (c >= 'A' && c <= 'Z') ||
                (c >= 'a' && c <= 'z') ||
                c == '+' ||
                c == '/' ||
                c == '=';
            if (!allowed)
            {
                throw new EraVerifyException("blob must be valid base64");
            }
        }

        byte[] raw;
        try
        {
            raw = Bytes.Base64Decode(text);
        }
        catch (BytesException)
        {
            throw new EraVerifyException("blob must be valid base64");
        }

        if (!string.Equals(Bytes.Base64Encode(raw), text, StringComparison.Ordinal))
        {
            throw new EraVerifyException("blob must be valid base64");
        }

        return raw;
    }

    private static CanonValue? Member(CanonValue obj, string name) =>
        obj.ObjectValue.TryGetValue(name, out var value) ? value : null;

    private static string ValueDisplay(CanonValue? value)
    {
        if (value is null || value.Kind == CanonKind.Null)
        {
            return "<nil>";
        }

        if (value.Kind == CanonKind.String)
        {
            return value.StringValue;
        }

        try
        {
            return Canon.Dumps(value);
        }
        catch (Exception)
        {
            return "<invalid>";
        }
    }

    /// <summary>Validates a seal record JSON value.</summary>
    public static ParsedRecord ParseRecordValue(CanonValue record)
    {
        if (record is null || record.Kind != CanonKind.Object)
        {
            throw new EraVerifyException("seal record must be a JSON object");
        }

        return ParseRecord(record);
    }

    /// <summary>Validates a seal record object.</summary>
    public static ParsedRecord ParseRecord(CanonValue record)
    {
        if (record is null || record.Kind != CanonKind.Object)
        {
            throw new EraVerifyException("seal record must be a JSON object");
        }

        var format = Member(record, "format");
        if (format is null || format.Kind != CanonKind.String || format.StringValue != Format)
        {
            throw new EraVerifyException($"unsupported seal format: {ValueDisplay(format)}");
        }

        var era = CheckEraValue("era", Member(record, "era"));
        var epoch = CheckEraValue("epoch", Member(record, "epoch"));

        if (!IsHexEven(Member(record, "habitat"), 0, out var habitatHex))
        {
            throw new EraVerifyException("habitat must be an even-length hex string");
        }

        byte[] habitat;
        try
        {
            habitat = Bytes.HexToBytes(habitatHex);
        }
        catch (BytesException)
        {
            throw new EraVerifyException("habitat must be an even-length hex string");
        }

        var blobValue = Member(record, "blob");
        if (blobValue is null || blobValue.Kind != CanonKind.String)
        {
            throw new EraVerifyException("blob must be a non-empty base64 string");
        }

        if (blobValue.StringValue.Length == 0)
        {
            throw new EraVerifyException("blob must be a non-empty base64 string");
        }

        var blob = DecodeBase64Strict(blobValue.StringValue);
        if (blob.Length < BubbleLife.LifeNonceBytes + BubbleLife.LifeTagBytes)
        {
            throw new EraVerifyException("blob is too short");
        }

        if (!IsHexEven(Member(record, "plaintext_sha256"), 64, out var expected))
        {
            throw new EraVerifyException("plaintext_sha256 must be 64 hex characters");
        }

        return new ParsedRecord(era, epoch, habitat, blob, expected.ToLowerInvariant());
    }

    private static void ValidateVaultKey(byte[]? vaultKey)
    {
        if (vaultKey is null || vaultKey.Length != 32)
        {
            throw new EraVerifyException("vault key must be exactly 32 bytes");
        }
    }

    /// <summary>Attempts to open a seal from the store.</summary>
    public static VerifyResult VerifySeal(
        CanonValue record,
        string storeRoot,
        byte[]? vaultKey,
        long window)
    {
        var defaultKey = DemoVaultKey();
        var vault = vaultKey ?? defaultKey;
        ValidateVaultKey(vault);
        var effectiveWindow = window == 0 ? 1 : window;
        var parsed = ParseRecord(record);
        var store = new EpochStore(storeRoot, effectiveWindow);

        byte[] key;
        try
        {
            key = store.Get(parsed.Era, vault, parsed.Epoch);
        }
        catch (EpochStoreException error)
        {
            return new VerifyResult("REFUSED", error.Message, parsed.Era);
        }

        byte[] plain;
        try
        {
            plain = BubbleLife.Open(key, parsed.Blob, parsed.Epoch, parsed.Habitat);
        }
        catch (LifeException error)
        {
            return new VerifyResult("REFUSED", error.Message, parsed.Era);
        }

        var actual = Bytes.BytesToHex(SHA256.HashData(plain));
        if (!string.Equals(actual, parsed.Expected, StringComparison.Ordinal))
        {
            return new VerifyResult("REFUSED", "plaintext digest mismatch", parsed.Era);
        }

        return new VerifyResult("OPENED", "era key present and message recovered", parsed.Era);
    }

    /// <summary>Prunes the store so <paramref name="era"/> is destroyed.</summary>
    public static long[] ShredEra(string storeRoot, long era, byte[]? vaultKey, long window)
    {
        if (era < 1 || era > BubbleLife.LifeMaxEpoch)
        {
            throw new EraVerifyException(
                $"era must be in [1, {BubbleLife.LifeMaxEpoch.ToString(CultureInfo.InvariantCulture)}]");
        }

        var defaultKey = DemoVaultKey();
        var vault = vaultKey ?? defaultKey;
        ValidateVaultKey(vault);
        var effectiveWindow = window == 0 ? 1 : window;
        var store = new EpochStore(storeRoot, effectiveWindow);
        return store.Prune(era + effectiveWindow + 1, vault);
    }

    /// <summary>Builds a seal record object.</summary>
    public static CanonValue MakeDemoSeal(
        string storeRoot,
        long era,
        byte[]? message,
        byte[]? vaultKey)
    {
        var effectiveEra = era == 0 ? DemoEra : era;
        if (effectiveEra < 1 || effectiveEra > BubbleLife.LifeMaxEpoch)
        {
            throw new EraVerifyException(
                $"era must be in [1, {BubbleLife.LifeMaxEpoch.ToString(CultureInfo.InvariantCulture)}]");
        }

        byte[] plaintext;
        if (message is null)
        {
            plaintext = (byte[])DemoMessage.Clone();
        }
        else if (message.Length == 0)
        {
            throw new EraVerifyException("message must be non-empty bytes");
        }
        else
        {
            plaintext = (byte[])message.Clone();
        }

        var defaultKey = DemoVaultKey();
        var vault = vaultKey ?? defaultKey;
        ValidateVaultKey(vault);

        EpochStore store;
        try
        {
            store = new EpochStore(storeRoot, 1);
        }
        catch (EpochStoreException error)
        {
            throw new EraVerifyException(error.Message);
        }

        byte[] key;
        try
        {
            key = store.Create(effectiveEra, vault);
        }
        catch (EpochStoreException error)
        {
            throw new EraVerifyException(error.Message);
        }

        var habitat = DemoHabitat();
        byte[] blob;
        try
        {
            blob = BubbleLife.Seal(key, plaintext, effectiveEra, habitat);
        }
        catch (LifeException error)
        {
            throw new EraVerifyException(error.Message);
        }

        return CanonValue.Object(
            ("format", CanonValue.String(Format)),
            ("era", CanonValue.Int(effectiveEra)),
            ("epoch", CanonValue.Int(effectiveEra)),
            ("habitat", CanonValue.String(Bytes.BytesToHex(habitat))),
            ("blob", CanonValue.String(Bytes.Base64Encode(blob))),
            ("plaintext_sha256", CanonValue.String(Bytes.BytesToHex(SHA256.HashData(plaintext)))));
    }

    /// <summary>Runs the ERA lifecycle demo.</summary>
    public static DemoResult RunDemo(string storeRoot)
    {
        var record = MakeDemoSeal(storeRoot, DemoEra, null, null);
        var before = VerifySeal(record, storeRoot, null, 0);
        var eraValue = Member(record, "era");
        var recordEra = eraValue is not null && TryIntFromValue(eraValue, out var parsedEra) ? parsedEra : 0;
        var destroyed = ShredEra(storeRoot, recordEra, null, 0);
        var after = VerifySeal(record, storeRoot, null, 0);
        var listed = destroyed.Contains(recordEra);
        var checks = new List<DemoCheck>
        {
            new("message opened before shred", before.Status == "OPENED"),
            new("era listed as destroyed", listed),
            new("message refused after shred", after.Status == "REFUSED"),
            new("refusal names the destroyed era", after.Reason.ToLowerInvariant().Contains("destroyed", StringComparison.Ordinal)),
        };
        return new DemoResult(record, before, destroyed, after, checks);
    }

    /// <summary>Reads a 64-hex vault key file.</summary>
    public static byte[] LoadVaultKey(string filePath)
    {
        string raw;
        try
        {
            raw = StrictUtf8.GetString(File.ReadAllBytes(filePath));
        }
        catch (Exception)
        {
            throw new EraVerifyException("vault key file must contain exactly 64 hex characters");
        }

        var text = raw.Trim();
        if (text.Length != 64)
        {
            throw new EraVerifyException("vault key file must contain exactly 64 hex characters");
        }

        foreach (var c in text)
        {
            if (!IsAsciiHexDigit(c))
            {
                throw new EraVerifyException("vault key file must contain exactly 64 hex characters");
            }
        }

        try
        {
            return Bytes.HexToBytes(text);
        }
        catch (BytesException)
        {
            throw new EraVerifyException("vault key file must contain exactly 64 hex characters");
        }
    }
}
