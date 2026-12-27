using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when signature binding refuses a key, context or operation.</summary>
public sealed class SignBindingException : Exception
{
    public SignBindingException(string message) : base(message)
    {
    }
}

/// <summary>A public key usable for signature verification.</summary>
public interface IPublicKey
{
    /// <summary>Returns the raw public key bytes.</summary>
    byte[] PublicBytesRaw();

    /// <summary>Checks one signature over <paramref name="message"/>.</summary>
    bool Verify(byte[] signature, byte[] message);
}

/// <summary>A private key usable for signing.</summary>
public interface IPrivateKey
{
    /// <summary>Returns the raw public key bytes.</summary>
    byte[] PublicKeyBytes();

    /// <summary>Signs a message with the underlying key.</summary>
    byte[] Sign(byte[] message);
}

/// <summary>A signing half (software key or HSM handle) exposing public bytes and sign.</summary>
public interface ISigningHalf
{
    /// <summary>Returns the raw public key bytes.</summary>
    byte[] PublicKeyBytes();

    /// <summary>Signs a message.</summary>
    byte[] Sign(byte[] message);
}

/// <summary>A 32-byte Ed25519 public key.</summary>
public sealed class Ed25519PublicKey : IPublicKey
{
    /// <summary>Ed25519 public key length in bytes.</summary>
    public const int Length = 32;

    private readonly byte[] _raw;

    private Ed25519PublicKey(byte[] raw)
    {
        _raw = raw;
    }

    /// <summary>Constructs a public key from raw bytes.</summary>
    public static Ed25519PublicKey FromBytes(byte[] bytes)
    {
        if (bytes is null || bytes.Length != Length)
        {
            throw new SignBindingException("Ed25519 public key must be 32 bytes");
        }

        return new Ed25519PublicKey((byte[])bytes.Clone());
    }

    /// <summary>Returns a copy of the public key bytes.</summary>
    public byte[] PublicBytesRaw() => (byte[])_raw.Clone();

    /// <summary>Checks a 64-byte signature over <paramref name="message"/>.</summary>
    public bool Verify(byte[] signature, byte[] message)
    {
        if (signature is null || message is null || signature.Length != SignBinding.Ed25519SignatureLen)
        {
            return false;
        }

        try
        {
            var signer = new Ed25519Signer();
            signer.Init(false, new Ed25519PublicKeyParameters(_raw, 0));
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }
}

/// <summary>An Ed25519 private key retaining its 32-byte seed.</summary>
public sealed class Ed25519PrivateKey : IPrivateKey
{
    private readonly byte[] _seed;
    private readonly Ed25519PublicKey _public;

    private Ed25519PrivateKey(byte[] seed, Ed25519PublicKey @public)
    {
        _seed = seed;
        _public = @public;
    }

    /// <summary>Generates a random Ed25519 key.</summary>
    public static Ed25519PrivateKey Generate()
    {
        return FromSeed(RandomNumberGenerator.GetBytes(32));
    }

    /// <summary>Constructs a key from a 32-byte seed.</summary>
    public static Ed25519PrivateKey FromSeed(byte[] seed)
    {
        if (seed is null || seed.Length != 32)
        {
            throw new SignBindingException("Ed25519 private key must be 32 bytes");
        }

        var seedCopy = (byte[])seed.Clone();
        var privateParameters = new Ed25519PrivateKeyParameters(seedCopy, 0);
        var publicBytes = privateParameters.GeneratePublicKey().GetEncoded();
        return new Ed25519PrivateKey(seedCopy, Ed25519PublicKey.FromBytes(publicBytes));
    }

    /// <summary>Constructs a key from a 32-byte private seed.</summary>
    public static Ed25519PrivateKey FromPrivateBytes(byte[] seed) => FromSeed(seed);

    /// <summary>Returns the public half.</summary>
    public Ed25519PublicKey PublicKey() => _public;

    /// <summary>Returns a copy of the seed.</summary>
    public byte[] PrivateBytesRaw() => (byte[])_seed.Clone();

    /// <summary>Returns the raw 64-byte Ed25519 signature.</summary>
    public byte[] Sign(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        try
        {
            var signer = new Ed25519Signer();
            signer.Init(true, new Ed25519PrivateKeyParameters(_seed, 0));
            signer.BlockUpdate(message, 0, message.Length);
            return signer.GenerateSignature();
        }
        catch (Exception)
        {
            throw new SignBindingException("Ed25519 signing failed");
        }
    }

    /// <summary>Returns the raw public key bytes.</summary>
    public byte[] PublicKeyBytes() => _public.PublicBytesRaw();
}

/// <summary>A 1952-byte ML-DSA-65 public key.</summary>
public sealed class MLDSA65PublicKey : IPublicKey
{
    /// <summary>ML-DSA-65 public key length in bytes.</summary>
    public const int Length = 1952;

    private readonly MLDsaPublicKeyParameters _public;
    private readonly byte[] _raw;

    private MLDSA65PublicKey(MLDsaPublicKeyParameters @public, byte[] raw)
    {
        _public = @public;
        _raw = raw;
    }

    /// <summary>Constructs a public key from raw FIPS 204 encoded bytes.</summary>
    public static MLDSA65PublicKey FromBytes(byte[] bytes)
    {
        if (bytes is null || bytes.Length != Length)
        {
            throw new SignBindingException("ML-DSA-65 public key must be 1952 bytes");
        }

        var copy = (byte[])bytes.Clone();
        try
        {
            var parameters = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, copy);
            return new MLDSA65PublicKey(parameters, copy);
        }
        catch (Exception ex)
        {
            throw new SignBindingException($"invalid ML-DSA-65 public key: {ex.Message}");
        }
    }

    /// <summary>Returns the 1952-byte public key.</summary>
    public byte[] PublicBytesRaw() => (byte[])_raw.Clone();

    /// <summary>Checks a 3309-byte ML-DSA-65 signature over <paramref name="message"/>.</summary>
    public bool Verify(byte[] signature, byte[] message)
    {
        if (signature is null || message is null || signature.Length != SignBinding.MlDsa65SignatureLen)
        {
            return false;
        }

        try
        {
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, true);
            signer.Init(false, _public);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }
}

/// <summary>An ML-DSA-65 private key retaining its 32-byte FIPS 204 seed.</summary>
public sealed class MLDSA65PrivateKey : IPrivateKey
{
    private readonly MLDsaPrivateKeyParameters _private;
    private readonly MLDSA65PublicKey _public;
    private readonly byte[] _seed;

    private MLDSA65PrivateKey(MLDsaPrivateKeyParameters @private, MLDSA65PublicKey @public, byte[] seed)
    {
        _private = @private;
        _public = @public;
        _seed = seed;
    }

    /// <summary>Generates a random ML-DSA-65 key.</summary>
    public static MLDSA65PrivateKey Generate()
    {
        return FromSeed(RandomNumberGenerator.GetBytes(32));
    }

    /// <summary>Builds the key from a 32-byte FIPS 204 seed.</summary>
    public static MLDSA65PrivateKey FromSeed(byte[] seed)
    {
        if (seed is null || seed.Length != 32)
        {
            throw new SignBindingException("ML-DSA-65 seed must be exactly 32 bytes");
        }

        var seedCopy = (byte[])seed.Clone();
        try
        {
            var privateParameters = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seedCopy);
            var publicBytes = privateParameters.GetPublicKeyEncoded();
            var publicKey = MLDSA65PublicKey.FromBytes(publicBytes);
            return new MLDSA65PrivateKey(privateParameters, publicKey, seedCopy);
        }
        catch (SignBindingException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new SignBindingException($"invalid ML-DSA-65 seed: {ex.Message}");
        }
    }

    /// <summary>Returns the public half.</summary>
    public MLDSA65PublicKey PublicKey() => _public;

    /// <summary>Returns the 32-byte seed.</summary>
    public byte[] PrivateBytesRaw() => (byte[])_seed.Clone();

    /// <summary>Returns a 3309-byte ML-DSA-65 signature.</summary>
    public byte[] Sign(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        try
        {
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, true);
            signer.Init(true, _private);
            signer.BlockUpdate(message, 0, message.Length);
            var signature = signer.GenerateSignature();
            if (signature is null || signature.Length != SignBinding.MlDsa65SignatureLen)
            {
                throw new SignBindingException("ML-DSA-65 signing failed");
            }

            return signature;
        }
        catch (SignBindingException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new SignBindingException("ML-DSA-65 signing failed");
        }
    }

    /// <summary>Returns the raw public key bytes.</summary>
    public byte[] PublicKeyBytes() => _public.PublicBytesRaw();
}

/// <summary>
/// Dual-signature binding over Ed25519 and ML-DSA-65. The signed message is
/// <c>context_bytes || sha256(payload)</c>, where
/// <c>context = "bubble-sig-v1|suite|era=N"</c>.
/// </summary>
public static class SignBinding
{
    /// <summary>Ed25519 signature length.</summary>
    public const int Ed25519SignatureLen = 64;

    /// <summary>ML-DSA-65 public key length.</summary>
    public const int MlDsa65PublicKeyLen = 1952;

    /// <summary>ML-DSA-65 signature length.</summary>
    public const int MlDsa65SignatureLen = 3309;

    /// <summary>Constructs an ML-DSA-65 private key from a seed.</summary>
    public static MLDSA65PrivateKey MlDsa65FromSeed(byte[] seed) => MLDSA65PrivateKey.FromSeed(seed);

    /// <summary>Constructs an ML-DSA-65 private key from a seed.</summary>
    public static MLDSA65PrivateKey PqcKeyFromSeed(byte[] seed) => MLDSA65PrivateKey.FromSeed(seed);

    /// <summary>Generates a random Ed25519 key.</summary>
    public static Ed25519PrivateKey NewKey() => Ed25519PrivateKey.Generate();

    /// <summary>Generates a random ML-DSA-65 key.</summary>
    public static MLDSA65PrivateKey NewPqcKey() => MLDSA65PrivateKey.Generate();

    /// <summary>Returns <c>bubble-sig-v1|suite|era=N</c>.</summary>
    public static string ContextString(string suiteId, long era)
    {
        if (!ValidSuiteId(suiteId))
        {
            throw new SignBindingException(
                "suite_id is not a valid token (allowed: [A-Za-z0-9._-], 1-64 chars; separators are not permitted inside fields)");
        }

        if (era < 0)
        {
            throw new SignBindingException("era must be a non-negative int");
        }

        return $"bubble-sig-v1|{suiteId}|era={era}";
    }

    /// <summary>Returns context bytes <c>|| sha256(payload)</c>.</summary>
    public static byte[] ContextMessage(string suiteId, long era, byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var context = Bytes.Utf8(ContextString(suiteId, era));
        var digest = SHA256.HashData(payload);
        return Bytes.ConcatBytes(context, digest);
    }

    /// <summary>Verifies one signature over the context message; fail closed.</summary>
    public static bool Verify(IPublicKey? publicKey, byte[]? signature, string suiteId, long era, byte[]? payload)
    {
        if (publicKey is null || signature is null || payload is null)
        {
            return false;
        }

        try
        {
            var message = ContextMessage(suiteId, era, payload);
            return publicKey.Verify(signature, message);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Signs a payload in a signature context.</summary>
    public static byte[] Sign(IPrivateKey key, string suiteId, long era, byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(key);
        var message = ContextMessage(suiteId, era, payload);
        return key.Sign(message);
    }

    /// <summary>Reports whether a value is a signing half, never raw key bytes.</summary>
    public static bool IsSigningHalf(object? value)
    {
        if (value is null or byte[])
        {
            return false;
        }

        return value is ISigningHalf;
    }

    /// <summary>Signs with two distinct signing halves.</summary>
    public static SignatureBundle BundleFromHalves(
        ISigningHalf classicalHalf,
        ISigningHalf pqcHalf,
        string suiteId,
        long era,
        byte[] payload)
    {
        var classicalPublic = HalfPublicBytes(classicalHalf, "classical_half");
        var pqcPublic = HalfPublicBytes(pqcHalf, "pqc_half");
        if (Bytes.ConstantTimeEqual(classicalPublic, pqcPublic))
        {
            throw new SignBindingException(
                "classical and PQC keys must be distinct: one key cannot occupy both roles");
        }

        var message = ContextMessage(suiteId, era, payload);
        return new SignatureBundle(classicalHalf.Sign(message), pqcHalf.Sign(message));
    }

    /// <summary>Signs using software keys.</summary>
    public static SignatureBundle BundleFor(
        Ed25519PrivateKey classicalKey,
        IPrivateKey pqcKey,
        string suiteId,
        long era,
        byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(classicalKey);
        ArgumentNullException.ThrowIfNull(pqcKey);
        var classicalPublic = classicalKey.PublicKeyBytes();
        var pqcPublic = pqcKey.PublicKeyBytes();
        if (Bytes.ConstantTimeEqual(classicalPublic, pqcPublic))
        {
            throw new SignBindingException(
                "classical and PQC keys must be distinct: one key cannot occupy both roles");
        }

        return BundleFromHalves(
            new SoftwareSigningHalf(classicalKey),
            new SoftwareSigningHalf(pqcKey),
            suiteId,
            era,
            payload);
    }

    private static bool ValidSuiteId(string? suiteId)
    {
        if (string.IsNullOrEmpty(suiteId) || suiteId.Length > 64)
        {
            return false;
        }

        var first = suiteId[0];
        if (!IsAsciiAlphanumeric(first))
        {
            return false;
        }

        for (var i = 1; i < suiteId.Length; i++)
        {
            var c = suiteId[i];
            if (!IsAsciiAlphanumeric(c) && c != '.' && c != '_' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');

    private static byte[] HalfPublicBytes(ISigningHalf? half, string name)
    {
        if (half is null || !IsSigningHalf(half))
        {
            throw new SignBindingException(
                $"{name} must be a SigningHalf with publicKeyBytes() and sign(); raw key bytes are refused (F8)");
        }

        var raw = half.PublicKeyBytes();
        if (raw is null || raw.Length == 0)
        {
            throw new SignBindingException($"{name}.publicKeyBytes() must return non-empty bytes");
        }

        return raw;
    }
}

/// <summary>An envelope's dual signature: classical half plus PQC half.</summary>
public sealed class SignatureBundle
{
    /// <summary>Ed25519 signature bytes, if present.</summary>
    public byte[]? ClassicalSig { get; }

    /// <summary>ML-DSA-65 signature bytes, if present.</summary>
    public byte[]? PqcSig { get; }

    /// <summary>Constructs a bundle from optional halves.</summary>
    public SignatureBundle(byte[]? classicalSig, byte[]? pqcSig)
    {
        ClassicalSig = classicalSig is null ? null : (byte[])classicalSig.Clone();
        PqcSig = pqcSig is null ? null : (byte[])pqcSig.Clone();
    }

    /// <summary>Checks both halves with distinct keys; verification is AND.</summary>
    public bool Verify(
        IPublicKey? classicalPublicKey,
        IPublicKey? pqcPublicKey,
        string suiteId,
        long era,
        byte[]? payload)
    {
        if (ClassicalSig is null || PqcSig is null || classicalPublicKey is null || pqcPublicKey is null || payload is null)
        {
            return false;
        }

        byte[] left;
        byte[] right;
        try
        {
            left = classicalPublicKey.PublicBytesRaw();
            right = pqcPublicKey.PublicBytesRaw();
        }
        catch (Exception)
        {
            return false;
        }

        if (Bytes.ConstantTimeEqual(left, right))
        {
            return false;
        }

        return SignBinding.Verify(classicalPublicKey, ClassicalSig, suiteId, era, payload)
            && SignBinding.Verify(pqcPublicKey, PqcSig, suiteId, era, payload);
    }
}

/// <summary>A signing half backed by a software key.</summary>
public sealed class SoftwareSigningHalf : ISigningHalf
{
    private readonly IPrivateKey _key;

    /// <summary>Adapts an Ed25519 or ML-DSA-65 private key.</summary>
    public SoftwareSigningHalf(IPrivateKey privateKey)
    {
        if (privateKey is null)
        {
            throw new SignBindingException("private_key must be a cryptography private key object");
        }

        _key = privateKey;
    }

    /// <summary>Returns the raw public key bytes.</summary>
    public byte[] PublicKeyBytes() => _key.PublicKeyBytes();

    /// <summary>Signs a message.</summary>
    public byte[] Sign(byte[] message)
    {
        if (message is null)
        {
            throw new SignBindingException("message must be bytes-like");
        }

        return _key.Sign(message);
    }
}

/// <summary>A signing half backed by a caller-supplied HSM handle.</summary>
public sealed class HsmSigningHalf : ISigningHalf
{
    private readonly ISigningHalf _key;

    /// <summary>Wraps a caller-supplied signing half.</summary>
    public HsmSigningHalf(ISigningHalf? hsmKey)
    {
        if (hsmKey is null || !SignBinding.IsSigningHalf(hsmKey))
        {
            throw new SignBindingException("hsm_key must expose publicKeyBytes() and sign()");
        }

        _key = hsmKey;
    }

    /// <summary>Wraps an optional signing half, refusing <c>null</c>.</summary>
    public static HsmSigningHalf FromOption(ISigningHalf? key)
    {
        if (key is null)
        {
            throw new SignBindingException("hsm_key must expose publicKeyBytes() and sign()");
        }

        return new HsmSigningHalf(key);
    }

    /// <summary>Returns the raw public key bytes.</summary>
    public byte[] PublicKeyBytes() => _key.PublicKeyBytes();

    /// <summary>Signs a message.</summary>
    public byte[] Sign(byte[] message)
    {
        if (message is null)
        {
            throw new SignBindingException("message must be bytes-like");
        }

        return _key.Sign(message);
    }
}
