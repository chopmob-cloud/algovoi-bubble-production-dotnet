using System.Globalization;
using System.Security.Cryptography;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when an era-KDF input is refused.</summary>
public sealed class KdfException : Exception
{
    public KdfException(string message) : base(message)
    {
    }
}

/// <summary>
/// Era key derivation: HKDF-SHA256 over a caller-supplied secret with a
/// five-field, length-prefixed info string (suite_id, era, habitat_digest,
/// mlkem_ct_digest, purpose).
/// </summary>
public static class EraKdf
{
    /// <summary>Derived era key length in bytes.</summary>
    public const int KeyLen = 32;

    /// <summary>Per-field input cap: bounds HKDF memory use.</summary>
    public const int MaxFieldLen = 65536;

    /// <summary>Era index ceiling.</summary>
    public const long MaxEra = 1024;

    /// <summary>Derives a 32-byte era key with the five-field length-prefixed HKDF-SHA256 info string.</summary>
    public static byte[] DeriveEraKey(
        byte[] secret,
        string suiteId,
        long era,
        byte[] habitatDigest,
        byte[] mlkemCtDigest,
        string purpose)
    {
        ArgumentNullException.ThrowIfNull(secret);
        ArgumentNullException.ThrowIfNull(suiteId);
        ArgumentNullException.ThrowIfNull(habitatDigest);
        ArgumentNullException.ThrowIfNull(mlkemCtDigest);
        ArgumentNullException.ThrowIfNull(purpose);
        CheckEra(era);
        if (habitatDigest.Length == 0)
        {
            throw new KdfException("habitat_digest must be non-empty");
        }

        if (mlkemCtDigest.Length == 0)
        {
            throw new KdfException("mlkem_ct_digest must be non-empty");
        }

        var eraText = era.ToString(CultureInfo.InvariantCulture);
        var fields = new[]
        {
            Bytes.Utf8(suiteId),
            Bytes.Utf8(eraText),
            habitatDigest,
            mlkemCtDigest,
            Bytes.Utf8(purpose),
        };

        using var info = new MemoryStream();
        foreach (var field in fields)
        {
            if (field.Length > MaxFieldLen)
            {
                throw new KdfException($"KDF info field too large: {field.Length} bytes (max {MaxFieldLen})");
            }

            info.Write(Bytes.UInt32BE((uint)field.Length));
            info.Write(field);
        }

        return HkdfSha256(secret, salt: null, info.ToArray(), KeyLen);
    }

    /// <summary>Advances a key with HKDF(salt=prev, ikm=empty, info=purpose:era).</summary>
    public static byte[] RatchetStep(byte[] prevKey, long era, string? purpose = "era")
    {
        ArgumentNullException.ThrowIfNull(prevKey);
        var effectivePurpose = purpose ?? "era";
        CheckEra(era);
        var info = Bytes.Utf8($"{effectivePurpose}:{era.ToString(CultureInfo.InvariantCulture)}");
        if (info.Length > MaxFieldLen)
        {
            throw new KdfException($"KDF info field too large: {info.Length} bytes (max {MaxFieldLen})");
        }

        return HkdfSha256([], prevKey, info, KeyLen);
    }

    /// <summary>
    /// Derives a forward chain beginning with <see cref="DeriveEraKey"/> and
    /// then <see cref="RatchetStep"/> for each subsequent era.
    /// </summary>
    public static Dictionary<long, byte[]> EraKeyChain(
        byte[] secret,
        IEnumerable<long> eras,
        string suiteId,
        byte[] habitatDigest,
        byte[] mlkemCtDigest,
        string? purpose = "era")
    {
        ArgumentNullException.ThrowIfNull(secret);
        ArgumentNullException.ThrowIfNull(eras);
        ArgumentNullException.ThrowIfNull(suiteId);
        ArgumentNullException.ThrowIfNull(habitatDigest);
        ArgumentNullException.ThrowIfNull(mlkemCtDigest);
        var effectivePurpose = purpose ?? "era";
        var output = new Dictionary<long, byte[]>();
        byte[]? previous = null;
        foreach (var era in eras)
        {
            var key = previous is null
                ? DeriveEraKey(secret, suiteId, era, habitatDigest, mlkemCtDigest, effectivePurpose)
                : RatchetStep(previous, era, effectivePurpose);
            previous = key;
            output[era] = key;
        }

        return output;
    }

    /// <summary>Returns the lower-case SHA-256 hex digest.</summary>
    public static string Sha256Hex(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Bytes.BytesToHex(SHA256.HashData(data));
    }

    private static byte[] HkdfSha256(byte[] ikm, byte[]? salt, byte[] info, int length)
    {
        const int hashLen = 32;
        var actualSalt = salt ?? new byte[hashLen];
        byte[] prk;
        using (var extract = new HMACSHA256(actualSalt))
        {
            prk = extract.ComputeHash(ikm);
        }

        var output = new byte[length];
        var previous = Array.Empty<byte>();
        var offset = 0;
        byte counter = 1;
        while (offset < length)
        {
            var input = new byte[previous.Length + info.Length + 1];
            Buffer.BlockCopy(previous, 0, input, 0, previous.Length);
            Buffer.BlockCopy(info, 0, input, previous.Length, info.Length);
            input[^1] = counter;
            using var expand = new HMACSHA256(prk);
            previous = expand.ComputeHash(input);
            var take = Math.Min(hashLen, length - offset);
            Buffer.BlockCopy(previous, 0, output, offset, take);
            offset += take;
            counter++;
        }

        return output;
    }

    private static void CheckEra(long era)
    {
        if (era < 0)
        {
            throw new KdfException($"era must be non-negative, got {era}");
        }

        if (era > MaxEra)
        {
            throw new KdfException($"era must be <= {MaxEra}, got {era}");
        }
    }
}
