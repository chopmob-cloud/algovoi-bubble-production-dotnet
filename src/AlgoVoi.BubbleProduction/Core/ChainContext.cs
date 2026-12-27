using System.Security.Cryptography;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when a habitat digest factory refuses its input.</summary>
public sealed class ChainContextException : Exception
{
    public ChainContextException(string message) : base(message)
    {
    }
}

/// <summary>Habitat digest factories binding era keys to one chain.</summary>
public static class ChainContext
{
    /// <summary>Domain tags reserved by other habitat factories.</summary>
    public static readonly string[] ReservedGenesisIds = ["evm", "named"];

    /// <summary>Binds an EVM chain by EIP-155 <paramref name="chainId"/>.</summary>
    public static byte[] MakeHabitatDigestEvm(ulong chainId, string name)
    {
        if (chainId == 0)
        {
            throw new ChainContextException($"chain_id must be a positive integer, got {chainId}");
        }

        if (string.IsNullOrEmpty(name) || name.Contains('\0'))
        {
            throw new ChainContextException("name must be a non-empty string without null bytes");
        }

        var preimage = Bytes.ConcatBytes(
            Bytes.Utf8("evm\0"),
            Bytes.UInt64BE(chainId),
            [0],
            Bytes.Utf8(name));
        return SHA256.HashData(preimage);
    }

    /// <summary>Hashes <c>genesis_id || 0x00 || raw genesis hash</c>.</summary>
    public static byte[] MakeHabitatDigest(string genesisId, string genesisHashB64)
    {
        if (string.IsNullOrEmpty(genesisId))
        {
            throw new ChainContextException("genesis_id must be a non-empty string");
        }

        if (genesisId.Contains('\0'))
        {
            throw new ChainContextException(
                "genesis_id must not contain null bytes; the null byte is used as a separator in the preimage and its presence would undermine the collision-resistance argument");
        }

        if (Array.IndexOf(ReservedGenesisIds, genesisId) >= 0)
        {
            throw new ChainContextException(
                $"genesis_id '{genesisId}' is reserved as a domain tag by another factory");
        }

        if (string.IsNullOrEmpty(genesisHashB64))
        {
            throw new ChainContextException("genesis_hash_b64 is not valid base64: empty input");
        }

        byte[] raw;
        try
        {
            raw = Bytes.Base64Decode(genesisHashB64);
        }
        catch (BytesException ex)
        {
            throw new ChainContextException($"genesis_hash_b64 is not valid base64: {ex.Message}");
        }

        if (raw.Length != 32)
        {
            throw new ChainContextException($"genesis hash must decode to 32 bytes, got {raw.Length}");
        }

        var preimage = Bytes.ConcatBytes(Bytes.Utf8(genesisId), [0], raw);
        return SHA256.HashData(preimage);
    }

    /// <summary>Hashes <c>named || 0x00 || canonical_name</c>.</summary>
    public static byte[] MakeHabitatDigestNamed(string canonicalName)
    {
        if (string.IsNullOrEmpty(canonicalName))
        {
            throw new ChainContextException("canonical_name must be a non-empty string");
        }

        if (canonicalName.Contains('\0'))
        {
            throw new ChainContextException("canonical_name must not contain null bytes");
        }

        var preimage = Bytes.ConcatBytes(Bytes.Utf8("named\0"), Bytes.Utf8(canonicalName));
        return SHA256.HashData(preimage);
    }
}
