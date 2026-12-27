using System.Security.Cryptography;
using System.Text;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Base error for production statement validation.</summary>
public class CryptoException : Exception
{
    public CryptoException(string message) : base(message)
    {
    }
}

/// <summary>Raised when the required hybrid primitive is unavailable.</summary>
public sealed class CryptoUnavailableException : CryptoException
{
    public CryptoUnavailableException(string message) : base(message)
    {
    }
}

/// <summary>Ed25519 + ML-DSA-65 public key pair.</summary>
public sealed class HybridPublicKey
{
    /// <summary>Ed25519 public key length in bytes.</summary>
    public const int ClassicalLength = 32;

    /// <summary>ML-DSA-65 public key length in bytes.</summary>
    public const int PqcLength = 1952;

    private readonly byte[] _classical;
    private readonly byte[] _pqc;

    /// <summary>Validates and copies raw public key bytes.</summary>
    public HybridPublicKey(byte[]? classical, byte[]? pqc)
    {
        if (classical is null || classical.Length != ClassicalLength)
        {
            throw new CryptoException("classical public key must be 32 bytes");
        }

        if (pqc is null || pqc.Length != PqcLength)
        {
            throw new CryptoException("ML-DSA-65 public key must be 1952 bytes");
        }

        _classical = (byte[])classical.Clone();
        _pqc = (byte[])pqc.Clone();
    }

    /// <summary>Returns a copy of the 32-byte Ed25519 public key.</summary>
    public byte[] Classical => (byte[])_classical.Clone();

    /// <summary>Returns a copy of the 1952-byte ML-DSA-65 public key.</summary>
    public byte[] Pqc => (byte[])_pqc.Clone();

    /// <summary>Returns the hex mapping shape used by fixtures and statements.</summary>
    public Dictionary<string, string> ToDict() => new(StringComparer.Ordinal)
    {
        ["classical"] = Bytes.BytesToHex(_classical),
        ["pqc"] = Bytes.BytesToHex(_pqc),
    };

    /// <summary>Returns the canonical JSON mapping shape used by fixtures and statements.</summary>
    public CanonValue ToCanon() => CanonValue.Object(
        ("classical", CanonValue.String(Bytes.BytesToHex(_classical))),
        ("pqc", CanonValue.String(Bytes.BytesToHex(_pqc))));

    /// <summary>Parses a <c>{classical, pqc}</c> hex mapping from a JSON value.</summary>
    public static HybridPublicKey FromDict(CanonValue value)
    {
        if (value.Kind != CanonKind.Object)
        {
            throw new CryptoException("public key mapping must have classical and pqc");
        }

        return FromMapping(value);
    }

    /// <summary>Parses a <c>{classical, pqc}</c> hex mapping.</summary>
    public static HybridPublicKey FromMapping(CanonValue map)
    {
        if (map.Kind != CanonKind.Object)
        {
            throw new CryptoException("public key mapping must have classical and pqc");
        }

        var fields = map.ObjectValue;
        if (fields.Count != 2 || !fields.ContainsKey("classical") || !fields.ContainsKey("pqc"))
        {
            throw new CryptoException("public key mapping must have classical and pqc");
        }

        if (fields["classical"].Kind != CanonKind.String || fields["pqc"].Kind != CanonKind.String)
        {
            throw new CryptoException("malformed public key hex");
        }

        byte[] classical;
        byte[] pqc;
        try
        {
            classical = Bytes.HexToBytes(fields["classical"].StringValue);
            pqc = Bytes.HexToBytes(fields["pqc"].StringValue);
        }
        catch (BytesException)
        {
            throw new CryptoException("malformed public key hex");
        }

        return new HybridPublicKey(classical, pqc);
    }
}

/// <summary>In-memory software hybrid key pair; production custody must protect it.</summary>
public sealed class HybridKeyPair
{
    private readonly Ed25519PrivateKey _classical;
    private readonly MLDSA65PrivateKey _pqc;
    private readonly HybridPublicKey _public;

    private HybridKeyPair(Ed25519PrivateKey classical, MLDSA65PrivateKey pqc)
    {
        _classical = classical;
        _pqc = pqc;
        _public = new HybridPublicKey(classical.PublicKeyBytes(), pqc.PublicKeyBytes());
    }

    /// <summary>Creates fresh random keys.</summary>
    public static HybridKeyPair Generate()
    {
        try
        {
            return new HybridKeyPair(SignBinding.NewKey(), SignBinding.NewPqcKey());
        }
        catch (Exception ex) when (ex is not CryptoException)
        {
            throw new CryptoUnavailableException(
                "ML-DSA-65 unavailable; refusing classical-only fallback (I10)");
        }
    }

    /// <summary>Derives keys from 32-byte raw seeds; never log them.</summary>
    public static HybridKeyPair FromPrivateSeeds(byte[]? classicalSeed, byte[]? pqcSeed)
    {
        if (classicalSeed is null || classicalSeed.Length != 32)
        {
            throw new CryptoException("classical seed must be 32 bytes");
        }

        if (pqcSeed is null || pqcSeed.Length != 32)
        {
            throw new CryptoException("PQC seed must be 32 bytes");
        }

        try
        {
            var classical = Ed25519PrivateKey.FromPrivateBytes(classicalSeed);
            var pqc = SignBinding.PqcKeyFromSeed(pqcSeed);
            return new HybridKeyPair(classical, pqc);
        }
        catch (SignBindingException ex)
        {
            throw new CryptoException(ex.Message);
        }
    }

    /// <summary>Returns the hybrid public key.</summary>
    public HybridPublicKey Public => _public;

    /// <summary>Returns the Ed25519 private key.</summary>
    public Ed25519PrivateKey ClassicalKey => _classical;

    /// <summary>Returns the ML-DSA-65 private key.</summary>
    public MLDSA65PrivateKey PqcKey => _pqc;

    /// <summary>Redacted representation; never exposes private material.</summary>
    public override string ToString() => "HybridKeyPair(<private material hidden>)";
}

/// <summary>Shared hybrid-signature statements for the production overlays.</summary>
public static class ProductionCommon
{
    /// <summary>Hybrid-signature suite for the production overlays.</summary>
    public const string ProductionSuite = "bubble-production-v1";

    /// <summary>Ed25519 public key length in bytes.</summary>
    public const int ClassicalPublicKeyLength = 32;

    /// <summary>ML-DSA-65 public key length in bytes.</summary>
    public const int PqcPublicKeyLength = 1952;

    private static readonly HashSet<string> StatementKeys = new(StringComparer.Ordinal)
    {
        "payload",
        "suite_id",
        "era",
        "classical_signature",
        "pqc_signature",
    };

    /// <summary>Signs a payload with a hybrid key pair.</summary>
    public static CanonValue SignPayload(
        HybridKeyPair? keypair,
        CanonValue payload,
        long era,
        string? suiteId = null)
    {
        if (keypair is null)
        {
            throw new CryptoException("signer must be a HybridKeyPair");
        }

        if (payload.Kind != CanonKind.Object)
        {
            throw new CryptoException("statement payload must be a dict");
        }

        var suite = string.IsNullOrEmpty(suiteId) ? ProductionSuite : suiteId;
        var encoded = Canon.CanonicalBytes(payload);
        SignatureBundle bundle;
        try
        {
            bundle = SignBinding.BundleFor(
                keypair.ClassicalKey,
                keypair.PqcKey,
                suite,
                era,
                encoded);
        }
        catch (SignBindingException ex)
        {
            throw new CryptoException(ex.Message);
        }

        if (bundle.ClassicalSig is null || bundle.PqcSig is null)
        {
            throw new CryptoException("hybrid signature bundle is incomplete");
        }

        return CanonValue.Object(
            ("payload", payload),
            ("suite_id", CanonValue.String(suite)),
            ("era", CanonValue.Int(era)),
            ("classical_signature", CanonValue.String(Bytes.BytesToHex(bundle.ClassicalSig))),
            ("pqc_signature", CanonValue.String(Bytes.BytesToHex(bundle.PqcSig))));
    }

    /// <summary>Fail-closed verification of a hybrid-signed canonical statement.</summary>
    public static bool VerifySignedStatement(
        CanonValue statement,
        HybridPublicKey? publicKey,
        long expectedEra,
        string? expectedSuite = null)
    {
        try
        {
            if (publicKey is null || statement.Kind != CanonKind.Object)
            {
                return false;
            }

            var fields = statement.ObjectValue;
            if (fields.Count != StatementKeys.Count || !fields.Keys.All(StatementKeys.Contains))
            {
                return false;
            }

            var expected = string.IsNullOrEmpty(expectedSuite) ? ProductionSuite : expectedSuite;
            if (fields["suite_id"].Kind != CanonKind.String ||
                !string.Equals(fields["suite_id"].StringValue, expected, StringComparison.Ordinal))
            {
                return false;
            }

            if (expectedEra < 0)
            {
                return false;
            }

            if (!TryIntFromValue(fields["era"], out var statementEra) ||
                statementEra != expectedEra)
            {
                return false;
            }

            if (fields["payload"].Kind != CanonKind.Object)
            {
                return false;
            }

            var encoded = Canon.CanonicalBytes(fields["payload"]);
            if (fields["classical_signature"].Kind != CanonKind.String ||
                fields["pqc_signature"].Kind != CanonKind.String)
            {
                return false;
            }

            var classicalSig = Bytes.HexToBytes(fields["classical_signature"].StringValue);
            var pqcSig = Bytes.HexToBytes(fields["pqc_signature"].StringValue);
            if (classicalSig.Length == 0 || pqcSig.Length == 0)
            {
                return false;
            }

            var edPublic = Ed25519PublicKey.FromBytes(publicKey.Classical);
            var pqcPublic = MLDSA65PublicKey.FromBytes(publicKey.Pqc);
            var bundle = new SignatureBundle(classicalSig, pqcSig);
            return bundle.Verify(
                edPublic,
                pqcPublic,
                expected,
                expectedEra,
                encoded);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Returns the lower-case SHA-256 hex of the canonical payload.</summary>
    public static string PayloadDigest(CanonValue payload)
    {
        if (payload.Kind != CanonKind.Object)
        {
            throw new CryptoException("statement payload must be a dict");
        }

        return EraKdf.Sha256Hex(Canon.CanonicalBytes(payload));
    }

    /// <summary>
    /// Syncs a directory entry after an atomic replace. A no-op on Windows,
    /// matching the references.
    /// </summary>
    public static void FsyncDirectory(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite);
            stream.Flush(flushToDisk: true);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or UnauthorizedAccessException or IOException)
        {
            // .NET has no portable directory-handle fsync; best effort on POSIX.
        }
    }

    private static bool TryIntFromValue(CanonValue value, out long number)
    {
        switch (value.Kind)
        {
            case CanonKind.Int:
                number = value.IntValue;
                return true;
            case CanonKind.BigInt:
                try
                {
                    number = checked((long)value.BigIntValue);
                    return true;
                }
                catch (OverflowException)
                {
                    number = 0;
                    return false;
                }

            case CanonKind.Float:
                var d = value.FloatValue;
                if (!double.IsFinite(d) || Math.Truncate(d) != d || d < long.MinValue || d > long.MaxValue)
                {
                    number = 0;
                    return false;
                }

                number = (long)d;
                return true;
            default:
                number = 0;
                return false;
        }
    }
}

/// <summary>
/// Shared coercion, token and comparison rules used by the production
/// overlays. Mirrors the Python reference's <c>_is_int</c>, <c>_is_number</c>,
/// <c>_token</c> and <c>_hex64</c> helpers.
/// </summary>
internal static class ProductionValues
{
    /// <summary>Python-style integer coercion (integral floats accepted, booleans never).</summary>
    public static bool TryIntFromValue(CanonValue? value, out long number)
    {
        number = 0;
        if (value is null)
        {
            return false;
        }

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

                return false;
            case CanonKind.Float:
                var d = value.FloatValue;
                if (double.IsFinite(d) &&
                    Math.Truncate(d) == d &&
                    d >= long.MinValue &&
                    d <= long.MaxValue)
                {
                    number = (long)d;
                    return true;
                }

                return false;
            default:
                return false;
        }
    }

    /// <summary>Strict Python <c>_is_int</c> check: only true integer values are accepted.</summary>
    public static bool TryStrictIntFromValue(CanonValue? value, out long number)
    {
        number = 0;
        if (value is null)
        {
            return false;
        }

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

                return false;
            default:
                return false;
        }
    }

    /// <summary>Python-style finite-number check; booleans are never numbers.</summary>
    public static bool TryFiniteNumber(CanonValue? value, out double number)
    {
        number = 0;
        if (value is null)
        {
            return false;
        }

        switch (value.Kind)
        {
            case CanonKind.Int:
                number = value.IntValue;
                return true;
            case CanonKind.BigInt:
                try
                {
                    var converted = (double)value.BigIntValue;
                    if (!double.IsFinite(converted))
                    {
                        return false;
                    }

                    number = converted;
                    return true;
                }
                catch (OverflowException)
                {
                    return false;
                }

            case CanonKind.Float:
                if (!double.IsFinite(value.FloatValue))
                {
                    return false;
                }

                number = value.FloatValue;
                return true;
            default:
                return false;
        }
    }

    /// <summary>Compares values with numeric coercion so 3, 3.0 and big-int 3 compare equal.</summary>
    public static bool ValuesEqual(CanonValue? left, CanonValue? right)
    {
        if (left is null || right is null)
        {
            return left is null && right is null;
        }

        if (TryIntFromValue(left, out var leftInt) && TryIntFromValue(right, out var rightInt))
        {
            return leftInt == rightInt;
        }

        return left.Equals(right);
    }

    /// <summary>Matches <c>^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z</c>.</summary>
    public static bool IsToken(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        if (!IsAsciiAlphanumeric(value[0]))
        {
            return false;
        }

        for (var i = 1; i < value.Length; i++)
        {
            var c = value[i];
            if (!IsAsciiAlphanumeric(c) && c != '.' && c != '_' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Matches <c>^[0-9a-f]{64}\Z</c>.</summary>
    public static bool IsHex64(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Counts Unicode code points, matching Python <c>len</c> and Rust <c>chars().count()</c>.</summary>
    public static int CodePointCount(string value) => value.EnumerateRunes().Count();

    /// <summary>Non-empty, non-whitespace and within the code-point bound.</summary>
    public static bool ValidReason(string? reason, int maxLength)
    {
        if (reason is null || string.IsNullOrWhiteSpace(reason))
        {
            return false;
        }

        return CodePointCount(reason) <= maxLength;
    }

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
