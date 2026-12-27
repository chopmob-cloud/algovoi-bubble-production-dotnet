using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Low-level provider boundary implemented by PKCS#11 or KMS clients.</summary>
public interface ISigningBackend
{
    /// <summary>Reports whether the backend supports <paramref name="role"/> for <paramref name="keyRef"/>.</summary>
    bool Capability(KeyRef keyRef, string role);

    /// <summary>Reports backend health.</summary>
    bool Health();

    /// <summary>Returns the raw public key bytes for <paramref name="keyRef"/>.</summary>
    byte[]? PublicBytes(KeyRef keyRef);

    /// <summary>Signs <paramref name="message"/> with <paramref name="keyRef"/>.</summary>
    byte[]? Sign(KeyRef keyRef, byte[] message);
}

/// <summary>One role-bound half of a composite signer.</summary>
public abstract class SigningHalf
{
    /// <summary>Returns <c>classical</c> or <c>pqc</c>.</summary>
    public abstract string Role { get; }

    /// <summary>Returns the opaque key reference.</summary>
    public abstract KeyRef KeyRef { get; }

    /// <summary>Returns a copy of the pinned public key bytes.</summary>
    public abstract byte[] PublicBytes { get; }

    /// <summary>Reports whether the half is ready to sign.</summary>
    public abstract bool Health();

    /// <summary>Signs <paramref name="message"/> with the backend half.</summary>
    public abstract byte[] Sign(byte[]? message);
}

/// <summary>Configuration for a backend signing half.</summary>
public sealed class HalfConfig
{
    /// <summary>Constructs a half configuration.</summary>
    public HalfConfig(string role, int expectedBytes)
    {
        Role = role;
        ExpectedBytes = expectedBytes;
    }

    /// <summary><c>classical</c> or <c>pqc</c>.</summary>
    public string Role { get; }

    /// <summary>Required public key byte length.</summary>
    public int ExpectedBytes { get; }
}

/// <summary>Adapts a backend for one hybrid half; pins public bytes at construction.</summary>
public class BackendSigningHalf : SigningHalf
{
    private readonly ISigningBackend _backend;
    private readonly KeyRef _ref;
    private readonly string _role;
    private readonly byte[] _public;

    /// <summary>Validates and binds a backend half.</summary>
    public BackendSigningHalf(ISigningBackend? backend, KeyRef? keyRef, HalfConfig config)
    {
        if (keyRef is null)
        {
            throw new SignerAdapterException("half key_ref must be a KeyRef");
        }

        if (backend is null)
        {
            throw new SignerAdapterException("half backend is not a signing backend");
        }

        if (config is null)
        {
            throw new SignerAdapterException("half backend is not a signing backend");
        }

        bool supported;
        try
        {
            supported = backend.Capability(keyRef, config.Role);
        }
        catch (Exception)
        {
            throw new SignerAdapterException("signing provider capability check failed");
        }

        if (!supported)
        {
            throw new SignerAdapterException("signing provider does not support the required half");
        }

        byte[]? raw;
        try
        {
            raw = backend.PublicBytes(keyRef);
        }
        catch (Exception)
        {
            throw new SignerAdapterException("signing provider public key unavailable");
        }

        if (raw is null || raw.Length != config.ExpectedBytes)
        {
            throw new SignerAdapterException("signing provider public key has wrong length");
        }

        _backend = backend;
        _ref = keyRef;
        _role = config.Role;
        _public = (byte[])raw.Clone();
    }

    /// <summary>Returns <c>classical</c> or <c>pqc</c>.</summary>
    public override string Role => _role;

    /// <summary>Returns the opaque key reference.</summary>
    public override KeyRef KeyRef => _ref;

    /// <summary>Returns a copy of the pinned public key bytes.</summary>
    public override byte[] PublicBytes => (byte[])_public.Clone();

    /// <summary>Reports whether the half is ready to sign.</summary>
    public override bool Health()
    {
        try
        {
            return _backend.Health();
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Signs <paramref name="message"/> with the backend half.</summary>
    public override byte[] Sign(byte[]? message)
    {
        if (message is null || message.Length == 0)
        {
            throw new SignerAdapterException("half signing message must be non-empty bytes");
        }

        byte[]? signature;
        try
        {
            signature = _backend.Sign(_ref, message);
        }
        catch (Exception)
        {
            throw new SignerAdapterException("signing provider unavailable");
        }

        if (signature is null || signature.Length == 0)
        {
            throw new SignerAdapterException("signing provider returned no signature");
        }

        return (byte[])signature.Clone();
    }

    /// <summary>Redacted representation; never exposes provider handles.</summary>
    public override string ToString() => $"{GetType().Name}(<provider hidden>)";
}

/// <summary>PKCS#11-backed signing half.</summary>
public sealed class PKCS11SigningHalf : BackendSigningHalf
{
    /// <summary>Builds a PKCS#11 half with the default <c>classical</c> role.</summary>
    public PKCS11SigningHalf(ISigningBackend? backend, KeyRef? keyRef, string role = "classical")
        : base(backend, keyRef, RoleConfig(role, "PKCS#11"))
    {
    }

    private static HalfConfig RoleConfig(string role, string label)
    {
        if (role != "classical" && role != "pqc")
        {
            throw new SignerAdapterException($"{label} half role must be classical or pqc");
        }

        return new HalfConfig(role, role == "classical" ? 32 : 1952);
    }
}

/// <summary>Cloud-KMS-backed signing half.</summary>
public sealed class KmsSigningHalf : BackendSigningHalf
{
    /// <summary>Builds a KMS half with the default <c>pqc</c> role.</summary>
    public KmsSigningHalf(ISigningBackend? backend, KeyRef? keyRef, string role = "pqc")
        : base(backend, keyRef, RoleConfig(role, "KMS"))
    {
    }

    private static HalfConfig RoleConfig(string role, string label)
    {
        if (role != "classical" && role != "pqc")
        {
            throw new SignerAdapterException($"{label} half role must be classical or pqc");
        }

        return new HalfConfig(role, role == "classical" ? 32 : 1952);
    }
}

/// <summary>Presents one <see cref="SignerProvider"/> over two backend halves.</summary>
public sealed class CompositeHybridSigner : SignerProvider
{
    private readonly KeyRef _ref;
    private readonly SigningHalf _classical;
    private readonly SigningHalf _pqc;
    private readonly HybridPublicKey _public;

    /// <summary>Validates and combines the classical and PQC halves.</summary>
    public CompositeHybridSigner(
        string keyId,
        SigningHalf? classical,
        SigningHalf? pqc,
        string keyVersion = "1")
    {
        _ref = new KeyRef(keyId, keyVersion);
        if (classical is null || pqc is null)
        {
            throw new SignerAdapterException("both halves must be SigningHalf instances");
        }

        if (classical.Role != "classical")
        {
            throw new SignerAdapterException("classical half has the wrong role");
        }

        if (pqc.Role != "pqc")
        {
            throw new SignerAdapterException("PQC half has the wrong role");
        }

        HybridPublicKey hybridPublic;
        try
        {
            hybridPublic = new HybridPublicKey(classical.PublicBytes, pqc.PublicBytes);
        }
        catch (Exception)
        {
            throw new SignerAdapterException("hybrid public key is invalid");
        }

        if (Bytes.ConstantTimeEqual(hybridPublic.Classical, hybridPublic.Pqc))
        {
            throw new SignerAdapterException("classical and PQC halves must use distinct keys");
        }

        _classical = classical;
        _pqc = pqc;
        _public = hybridPublic;
    }

    /// <summary>Stable key identifier used in broker policy.</summary>
    public override string KeyId => _ref.KeyId;

    /// <summary>Opaque key reference; never private key bytes.</summary>
    public override KeyRef KeyRef => _ref;

    /// <summary>Hybrid public key used by callers to verify statements.</summary>
    public override HybridPublicKey Public => _public;

    /// <summary>Reports whether both halves are healthy.</summary>
    public override bool Health()
    {
        try
        {
            return _classical.Health() && _pqc.Health();
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Returns a hybrid-signed statement over <paramref name="message"/>.</summary>
    public override CanonValue Sign(byte[]? message)
    {
        if (message is null || message.Length == 0)
        {
            throw new SignerAdapterException("message must be non-empty bytes");
        }

        if (!Health())
        {
            throw new SignerAdapterException("sign provider unavailable");
        }

        var payload = CanonValue.Object(
            ("message_hex", CanonValue.String(Bytes.BytesToHex(message))));
        byte[] classicalSig;
        byte[] pqcSig;
        try
        {
            var encoded = Canon.CanonicalBytes(payload);
            var signedMessage = SignBinding.ContextMessage(ProductionCommon.ProductionSuite, 0, encoded);
            classicalSig = _classical.Sign(signedMessage);
            pqcSig = _pqc.Sign(signedMessage);
        }
        catch (Exception)
        {
            throw new SignerAdapterException("signing provider unavailable");
        }

        if (classicalSig is null || pqcSig is null)
        {
            throw new SignerAdapterException("signing provider unavailable");
        }

        var statement = CanonValue.Object(
            ("payload", payload),
            ("suite_id", CanonValue.String(ProductionCommon.ProductionSuite)),
            ("era", CanonValue.Int(0)),
            ("classical_signature", CanonValue.String(Bytes.BytesToHex(classicalSig))),
            ("pqc_signature", CanonValue.String(Bytes.BytesToHex(pqcSig))));
        if (!ProductionCommon.VerifySignedStatement(statement, _public, expectedEra: 0))
        {
            throw new SignerAdapterException("signer returned invalid statement");
        }

        return statement;
    }

    /// <summary>Redacted representation; never exposes provider handles.</summary>
    public override string ToString() =>
        "CompositeHybridSigner(<provider handles and private material hidden>)";
}
