using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised when an adapter input or call violates the signer contract.</summary>
public sealed class SignerAdapterException : Exception
{
    public SignerAdapterException(string message) : base(message)
    {
    }
}

/// <summary>Constants shared by the signer adapter surface.</summary>
public static class SignerAdapter
{
    /// <summary>Hybrid signer algorithm identifier.</summary>
    public const string SignerAlgorithm = "bubble-production-hybrid-v1";
}

/// <summary>Opaque bounded key reference carrying no private material.</summary>
public sealed class KeyRef : IEquatable<KeyRef>
{
    private const int MaxKeyIdLength = 64;
    private const int MaxKeyVersionLength = 32;

    /// <summary>Validates a key id and an optional version.</summary>
    public KeyRef(string keyId, string version = "1")
    {
        if (!ValidKeyToken(keyId, MaxKeyIdLength))
        {
            throw new SignerAdapterException("key_id must be a bounded token");
        }

        if (!ValidKeyToken(version, MaxKeyVersionLength))
        {
            throw new SignerAdapterException("key version must be a bounded token");
        }

        KeyId = keyId;
        Version = version;
    }

    /// <summary>Returns the key identifier.</summary>
    public string KeyId { get; }

    /// <summary>Returns the key version.</summary>
    public string Version { get; }

    /// <summary>Value equality over key identifier and version.</summary>
    public bool Equals(KeyRef? other) =>
        other is not null &&
        string.Equals(KeyId, other.KeyId, StringComparison.Ordinal) &&
        string.Equals(Version, other.Version, StringComparison.Ordinal);

    /// <summary>Value equality over key identifier and version.</summary>
    public override bool Equals(object? obj) => Equals(obj as KeyRef);

    /// <summary>Hash code over key identifier and version.</summary>
    public override int GetHashCode() => HashCode.Combine(KeyId, Version);

    private static bool ValidKeyToken(string? text, int maxLength)
    {
        if (string.IsNullOrEmpty(text) || text.Length > maxLength)
        {
            return false;
        }

        if (!IsAsciiAlphanumeric(text[0]))
        {
            return false;
        }

        for (var i = 1; i < text.Length; i++)
        {
            var c = text[i];
            if (!IsAsciiAlphanumeric(c) && c != '_' && c != '.' && c != ':' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

/// <summary>Minimal boundary between the broker and a signing implementation.</summary>
public abstract class SignerProvider
{
    /// <summary>Hybrid signer algorithm identifier.</summary>
    public virtual string AlgorithmId => SignerAdapter.SignerAlgorithm;

    /// <summary>Stable key identifier used in broker policy.</summary>
    public abstract string KeyId { get; }

    /// <summary>Opaque key reference; never private key bytes.</summary>
    public abstract KeyRef KeyRef { get; }

    /// <summary>Hybrid public key used by callers to verify statements.</summary>
    public abstract HybridPublicKey Public { get; }

    /// <summary>Returns true only when the adapter is ready to sign.</summary>
    public abstract bool Health();

    /// <summary>Returns a hybrid-signed statement over <paramref name="message"/>.</summary>
    public abstract CanonValue Sign(byte[]? message);
}

/// <summary>Software signing-provider fixture; not an HSM or custody claim.</summary>
public sealed class SoftwareSigner : SignerProvider
{
    private readonly KeyRef _ref;
    private readonly HybridKeyPair _keypair;

    /// <summary>Builds a software signer over a hybrid key pair.</summary>
    public SoftwareSigner(string keyId, HybridKeyPair? keypair, string keyVersion = "1")
    {
        _ref = new KeyRef(keyId, keyVersion);
        if (keypair is null)
        {
            throw new SignerAdapterException("signer keypair must be a HybridKeyPair");
        }

        _keypair = keypair;
    }

    /// <summary>Stable key identifier used in broker policy.</summary>
    public override string KeyId => _ref.KeyId;

    /// <summary>Opaque key reference; never private key bytes.</summary>
    public override KeyRef KeyRef => _ref;

    /// <summary>Hybrid public key used by callers to verify statements.</summary>
    public override HybridPublicKey Public => _keypair.Public;

    /// <summary>Software fixture is always healthy.</summary>
    public override bool Health() => true;

    /// <summary>Returns a hybrid-signed statement over <paramref name="message"/>.</summary>
    public override CanonValue Sign(byte[]? message)
    {
        if (message is null || message.Length == 0)
        {
            throw new SignerAdapterException("message must be non-empty bytes");
        }

        var payload = CanonValue.Object(
            ("message_hex", CanonValue.String(Bytes.BytesToHex(message))));
        try
        {
            return ProductionCommon.SignPayload(_keypair, payload, 0, ProductionCommon.ProductionSuite);
        }
        catch (CryptoException ex)
        {
            throw new SignerAdapterException(ex.Message);
        }
    }

    /// <summary>Redacted representation; never exposes private material.</summary>
    public override string ToString() => "SoftwareSigner(<private material hidden>)";
}
