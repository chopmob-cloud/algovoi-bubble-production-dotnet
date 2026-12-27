using System.Globalization;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Broker;

/// <summary>Kinds of value returned by an injected PKCS#11 binding.</summary>
public enum Pkcs11ValueKind
{
    /// <summary>Raw byte value (<c>[]byte</c> in Go).</summary>
    Bytes,

    /// <summary>Text value (<c>string</c> in Go).</summary>
    Str,

    /// <summary>Integer value.</summary>
    Int,

    /// <summary>Boolean value.</summary>
    Bool,

    /// <summary>Null/absent value (Go <c>nil</c>).</summary>
    Null,
}

/// <summary>One injected attribute or signature value.</summary>
public sealed class Pkcs11Value
{
    private readonly byte[]? _bytes;
    private readonly string? _text;
    private readonly long _integer;
    private readonly bool _boolean;

    private Pkcs11Value(Pkcs11ValueKind kind)
    {
        Kind = kind;
    }

    private Pkcs11Value(byte[] bytes) : this(Pkcs11ValueKind.Bytes)
    {
        _bytes = bytes;
    }

    private Pkcs11Value(string text) : this(Pkcs11ValueKind.Str)
    {
        _text = text;
    }

    private Pkcs11Value(long value) : this(Pkcs11ValueKind.Int)
    {
        _integer = value;
    }

    private Pkcs11Value(bool value) : this(Pkcs11ValueKind.Bool)
    {
        _boolean = value;
    }

    /// <summary>The null/absent value.</summary>
    public static Pkcs11Value Null { get; } = new(Pkcs11ValueKind.Null);

    /// <summary>The kind of this value.</summary>
    public Pkcs11ValueKind Kind { get; }

    /// <summary>Constructs a byte value; the bytes are copied.</summary>
    public static Pkcs11Value FromBytes(byte[]? bytes)
    {
        if (bytes is null)
        {
            return Null;
        }

        return new Pkcs11Value((byte[])bytes.Clone());
    }

    /// <summary>Constructs a text value.</summary>
    public static Pkcs11Value FromString(string? text)
    {
        if (text is null)
        {
            return Null;
        }

        return new Pkcs11Value(text);
    }

    /// <summary>Constructs an integer value.</summary>
    public static Pkcs11Value FromInt(long value) => new(value);

    /// <summary>Constructs a boolean value.</summary>
    public static Pkcs11Value FromBool(bool value) => new(value);

    /// <summary>Returns a copy of the byte slice when this value carries bytes.</summary>
    public byte[]? AsBytes() => Kind == Pkcs11ValueKind.Bytes ? (byte[])_bytes!.Clone() : null;

    /// <summary>Returns the string when this value carries text.</summary>
    public string? AsStr() => Kind == Pkcs11ValueKind.Str ? _text : null;

    /// <summary>Returns the integer when this value carries an integer.</summary>
    public long? AsInt() => Kind == Pkcs11ValueKind.Int ? _integer : null;

    /// <summary>Returns the boolean when this value carries a boolean.</summary>
    public bool? AsBool() => Kind == Pkcs11ValueKind.Bool ? _boolean : null;
}

/// <summary>Injected PKCS#11 mechanism description.</summary>
public sealed class Pkcs11Mechanism
{
    private Pkcs11Mechanism(long? value, string? name)
    {
        Value = value;
        Name = name;
    }

    /// <summary>Numeric mechanism constant when supplied.</summary>
    public long? Value { get; }

    /// <summary>Advertised mechanism name when supplied.</summary>
    public string? Name { get; }

    /// <summary>Constructs a mechanism from a numeric constant.</summary>
    public static Pkcs11Mechanism New(long value) => new(value, null);

    /// <summary>Constructs a mechanism from an advertised name.</summary>
    public static Pkcs11Mechanism Named(string name) => new(null, name);

    /// <summary>Constructs a mechanism carrying both a constant and a name.</summary>
    public static Pkcs11Mechanism WithValueAndName(long value, string name) => new(value, name);

    /// <summary>Returns the upper-cased mechanism name used for capability matching.</summary>
    public string MechanismName()
    {
        if (Name is not null)
        {
            return Name.ToUpperInvariant();
        }

        return Value.HasValue ? Value.Value.ToString(CultureInfo.InvariantCulture) : string.Empty;
    }
}

/// <summary>One token object.</summary>
public interface IPkcs11Object
{
    /// <summary>Returns one object attribute (<c>GetAttribute</c>).</summary>
    Pkcs11Value GetAttribute(string attribute);

    /// <summary>Signs <paramref name="message"/> with <paramref name="mechanism"/> (<c>Sign</c>).</summary>
    Pkcs11Value Sign(byte[] message, Pkcs11Mechanism mechanism);
}

/// <summary>Exposes the token mechanisms.</summary>
public interface IPkcs11Slot
{
    /// <summary>Returns the mechanisms advertised by the slot.</summary>
    IReadOnlyList<Pkcs11Mechanism> GetMechanisms();
}

/// <summary>An opened token handle.</summary>
public interface IPkcs11Token
{
    /// <summary>Returns the token slot.</summary>
    IPkcs11Slot? Slot();

    /// <summary>Opens a session for <paramref name="userPin"/>.</summary>
    IPkcs11Session? Open(string userPin, bool rw);
}

/// <summary>A logged-in session over a token.</summary>
public interface IPkcs11Session
{
    /// <summary>Returns the session token.</summary>
    IPkcs11Token? Token();

    /// <summary>Returns objects matching the label and CKA_ID lookup attributes.</summary>
    IReadOnlyList<IPkcs11Object> GetObjects(IReadOnlyDictionary<string, Pkcs11Value> attributes);

    /// <summary>Closes the session.</summary>
    void Close();
}

/// <summary>A loaded PKCS#11 module.</summary>
public interface IPkcs11Lib
{
    /// <summary>Returns tokens matching <paramref name="tokenLabel"/>.</summary>
    IReadOnlyList<IPkcs11Token> GetTokens(string tokenLabel);
}

/// <summary>Loads a PKCS#11 module by path; an absent loader fails closed.</summary>
public delegate IPkcs11Lib? Pkcs11LibLoader(string modulePath);

/// <summary>Mechanism constructor (<c>PKCS11API.Mechanism</c>).</summary>
public delegate Pkcs11Mechanism Pkcs11MechanismConstructor(long value);

/// <summary>
/// Names the binding attribute/object-class keys and mechanism constructor,
/// mirroring the Go <c>PKCS11API</c> and TypeScript injected API object.
/// </summary>
public sealed class Pkcs11Api
{
    /// <summary>Builds an API descriptor with the supplied key names.</summary>
    public Pkcs11Api(
        string attributeClass,
        string attributeLabel,
        string attributeId,
        string attributeEcPoint,
        string publicKeyClass,
        string privateKeyClass)
    {
        AttributeClass = attributeClass ?? throw new ArgumentNullException(nameof(attributeClass));
        AttributeLabel = attributeLabel ?? throw new ArgumentNullException(nameof(attributeLabel));
        AttributeId = attributeId ?? throw new ArgumentNullException(nameof(attributeId));
        AttributeEcPoint = attributeEcPoint ?? throw new ArgumentNullException(nameof(attributeEcPoint));
        PublicKeyClass = publicKeyClass ?? throw new ArgumentNullException(nameof(publicKeyClass));
        PrivateKeyClass = privateKeyClass ?? throw new ArgumentNullException(nameof(privateKeyClass));
    }

    private Pkcs11Api(Pkcs11Api source, Pkcs11MechanismConstructor constructor)
        : this(
            source.AttributeClass,
            source.AttributeLabel,
            source.AttributeId,
            source.AttributeEcPoint,
            source.PublicKeyClass,
            source.PrivateKeyClass)
    {
        Mechanism = constructor;
    }

    /// <summary>CKA_CLASS attribute name.</summary>
    public string AttributeClass { get; }

    /// <summary>CKA_LABEL attribute name.</summary>
    public string AttributeLabel { get; }

    /// <summary>CKA_ID attribute name.</summary>
    public string AttributeId { get; }

    /// <summary>CKA_EC_POINT attribute name.</summary>
    public string AttributeEcPoint { get; }

    /// <summary>Public-key class value.</summary>
    public string PublicKeyClass { get; }

    /// <summary>Private-key class value.</summary>
    public string PrivateKeyClass { get; }

    /// <summary>Numeric mechanism constructor.</summary>
    public Pkcs11MechanismConstructor? Mechanism { get; }

    /// <summary>Returns a copy carrying a numeric mechanism constructor.</summary>
    public Pkcs11Api WithMechanism(Pkcs11MechanismConstructor constructor)
    {
        ArgumentNullException.ThrowIfNull(constructor);
        return new Pkcs11Api(this, constructor);
    }
}

/// <summary>Pins the token objects of one signing half.</summary>
public sealed class Pkcs11KeySpec
{
    /// <summary>Validates and constructs a pinned key spec.</summary>
    public Pkcs11KeySpec(string label, byte[]? objectId, string role, long? mechanism = null)
    {
        if (string.IsNullOrEmpty(label))
        {
            throw new SignerAdapterException("PKCS#11 key label must be non-empty");
        }

        if (objectId is null || objectId.Length == 0)
        {
            throw new SignerAdapterException("PKCS#11 key id must be non-empty bytes");
        }

        if (role != "classical" && role != "pqc")
        {
            throw new SignerAdapterException("PKCS#11 role must be classical or pqc");
        }

        Label = label;
        _objectId = (byte[])objectId.Clone();
        Role = role;
        Mechanism = mechanism;
    }

    private readonly byte[] _objectId;

    /// <summary>Object label (CKA_LABEL).</summary>
    public string Label { get; }

    /// <summary>Object CKA_ID bytes.</summary>
    public byte[] ObjectId => (byte[])_objectId.Clone();

    /// <summary><c>classical</c> or <c>pqc</c>.</summary>
    public string Role { get; }

    /// <summary>Optional numeric mechanism.</summary>
    public long? Mechanism { get; }
}

/// <summary>One keyRef/spec pair for slice-form key specs.</summary>
public sealed class Pkcs11KeySpecEntry
{
    /// <summary>Constructs an entry; either field may be absent for validation tests.</summary>
    public Pkcs11KeySpecEntry(KeyRef? keyRef, Pkcs11KeySpec? spec)
    {
        KeyRef = keyRef;
        Spec = spec;
    }

    /// <summary>Opaque key reference.</summary>
    public KeyRef? KeyRef { get; }

    /// <summary>Pinned key spec.</summary>
    public Pkcs11KeySpec? Spec { get; }
}

/// <summary>Configures <see cref="Pkcs11TokenBackend"/>.</summary>
public sealed class Pkcs11BackendOptions
{
    /// <summary>PKCS#11 module path.</summary>
    public string ModulePath { get; set; } = string.Empty;

    /// <summary>Token label.</summary>
    public string TokenLabel { get; set; } = string.Empty;

    /// <summary>User PIN used to open token sessions.</summary>
    public string UserPin { get; set; } = string.Empty;

    /// <summary>Pinned key specs.</summary>
    public IList<Pkcs11KeySpecEntry> KeySpecs { get; set; } = new List<Pkcs11KeySpecEntry>();

    /// <summary>Module loader; absent fails closed.</summary>
    public Pkcs11LibLoader? LibLoader { get; set; }

    /// <summary>Binding API descriptor; required.</summary>
    public Pkcs11Api? Api { get; set; }
}

/// <summary>
/// PKCS#11 token backend implementing <see cref="ISigningBackend"/>. The user
/// PIN and token sessions stay inside this object; private key material is
/// never exported. No native PKCS#11 binding is loaded by this port and no
/// P/Invoke or unsafe code is used: the binding API and library loader are
/// injected through <see cref="Pkcs11BackendOptions"/>.
/// </summary>
public sealed class Pkcs11TokenBackend : ISigningBackend
{
    private readonly string _modulePath;
    private readonly string _tokenLabel;
    private readonly string _pin;
    private readonly List<(KeyRef Reference, Pkcs11KeySpec Spec)> _specs;
    private readonly Pkcs11LibLoader _loadLib;
    private readonly Pkcs11Api _api;

    /// <summary>Validates options and binds the token backend.</summary>
    public Pkcs11TokenBackend(Pkcs11BackendOptions? options)
    {
        if (options is null)
        {
            throw new SignerAdapterException("PKCS#11 key specs must be a mapping");
        }

        if (string.IsNullOrEmpty(options.ModulePath))
        {
            throw new SignerAdapterException("PKCS#11 module path must be non-empty");
        }

        if (string.IsNullOrEmpty(options.TokenLabel))
        {
            throw new SignerAdapterException("PKCS#11 token label must be non-empty");
        }

        if (string.IsNullOrEmpty(options.UserPin))
        {
            throw new SignerAdapterException("PKCS#11 user PIN must be non-empty");
        }

        if (options.KeySpecs is null || options.KeySpecs.Count == 0)
        {
            throw new SignerAdapterException("PKCS#11 key specs must be a mapping");
        }

        var specs = new List<(KeyRef, Pkcs11KeySpec)>();
        foreach (var entry in options.KeySpecs)
        {
            if (entry?.KeyRef is null || entry.Spec is null)
            {
                throw new SignerAdapterException("invalid PKCS#11 key spec entry");
            }

            specs.Add((entry.KeyRef, entry.Spec));
        }

        if (options.LibLoader is null)
        {
            throw new SignerAdapterException("PKCS#11 native binding is not installed");
        }

        if (options.Api is null)
        {
            throw new SignerAdapterException("PKCS#11 binding API is required");
        }

        _modulePath = options.ModulePath;
        _tokenLabel = options.TokenLabel;
        _pin = options.UserPin;
        _specs = specs;
        _loadLib = options.LibLoader;
        _api = options.Api;
    }

    /// <summary>Redacted representation; never exposes the PIN or token objects.</summary>
    public override string ToString() => "PKCS11TokenBackend(<PIN, session and private objects hidden>)";

    private static SignerAdapterException TokenUnavailable() =>
        new("PKCS#11 token unavailable");

    private Pkcs11KeySpec Spec(KeyRef? keyRef, string role)
    {
        if (keyRef is null)
        {
            throw new SignerAdapterException("PKCS#11 key reference is invalid");
        }

        foreach (var (reference, spec) in _specs)
        {
            if (string.Equals(reference.KeyId, keyRef.KeyId, StringComparison.Ordinal) &&
                string.Equals(reference.Version, keyRef.Version, StringComparison.Ordinal))
            {
                if (!string.Equals(spec.Role, role, StringComparison.Ordinal))
                {
                    throw new SignerAdapterException("PKCS#11 key reference is not provisioned");
                }

                return spec;
            }
        }

        throw new SignerAdapterException("PKCS#11 key reference is not provisioned");
    }

    private SessionGuard Open()
    {
        try
        {
            var lib = _loadLib(_modulePath);
            if (lib is null)
            {
                throw TokenUnavailable();
            }

            var tokens = lib.GetTokens(_tokenLabel);
            if (tokens is null || tokens.Count == 0 || tokens[0] is null)
            {
                throw TokenUnavailable();
            }

            var session = tokens[0].Open(_pin, false);
            if (session is null)
            {
                throw TokenUnavailable();
            }

            return new SessionGuard(session);
        }
        catch (SignerAdapterException)
        {
            throw;
        }
        catch (Exception)
        {
            throw TokenUnavailable();
        }
    }

    private List<Pkcs11Mechanism> SupportedMechanisms()
    {
        using var guard = Open();
        try
        {
            var token = guard.Session.Token();
            if (token is null)
            {
                throw TokenUnavailable();
            }

            var slot = token.Slot();
            if (slot is null)
            {
                throw TokenUnavailable();
            }

            var mechanisms = slot.GetMechanisms();
            return mechanisms is null ? new List<Pkcs11Mechanism>() : new List<Pkcs11Mechanism>(mechanisms);
        }
        catch (SignerAdapterException)
        {
            throw;
        }
        catch (Exception)
        {
            throw TokenUnavailable();
        }
    }

    private IPkcs11Object FindObject(IPkcs11Session session, Pkcs11KeySpec spec, string objectClass)
    {
        try
        {
            var klass = string.Equals(objectClass, "PUBLIC_KEY", StringComparison.Ordinal)
                ? _api.PublicKeyClass
                : _api.PrivateKeyClass;
            var attributes = new Dictionary<string, Pkcs11Value>(StringComparer.Ordinal)
            {
                [_api.AttributeClass] = Pkcs11Value.FromString(klass),
                [_api.AttributeLabel] = Pkcs11Value.FromString(spec.Label),
                [_api.AttributeId] = Pkcs11Value.FromBytes(spec.ObjectId),
            };
            var objects = session.GetObjects(attributes);
            if (objects is not null)
            {
                foreach (var candidate in objects)
                {
                    if (candidate is not null)
                    {
                        return candidate;
                    }
                }
            }

            throw new SignerAdapterException("PKCS#11 key object unavailable");
        }
        catch (SignerAdapterException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new SignerAdapterException("PKCS#11 key object unavailable");
        }
    }

    private bool ObjectsAvailable(Pkcs11KeySpec spec)
    {
        try
        {
            using var guard = Open();
            _ = FindObject(guard.Session, spec, "PUBLIC_KEY");
            _ = FindObject(guard.Session, spec, "PRIVATE_KEY");
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private byte[] PublicFor(KeyRef keyRef, string role)
    {
        var spec = Spec(keyRef, role);
        using var guard = Open();
        try
        {
            var obj = FindObject(guard.Session, spec, "PUBLIC_KEY");
            var point = obj.GetAttribute(_api.AttributeEcPoint);
            var raw = point?.AsBytes();
            if (raw is null)
            {
                throw new SignerAdapterException("PKCS#11 public key is malformed");
            }

            // PKCS#11 returns the Ed25519 point wrapped in a DER OCTET STRING.
            if (raw.Length == 34 && raw[0] == 0x04 && raw[1] == 0x20)
            {
                return raw[2..];
            }

            if (raw.Length == 32)
            {
                return raw;
            }

            throw new SignerAdapterException("PKCS#11 public key has wrong length");
        }
        catch (SignerAdapterException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new SignerAdapterException("PKCS#11 public key unavailable");
        }
    }

    private static Pkcs11Mechanism BuildMechanism(Pkcs11Api api, long value)
    {
        var constructor = api.Mechanism;
        if (constructor is null)
        {
            throw new SignerAdapterException("pkcs11 mechanism unavailable");
        }

        try
        {
            return constructor(value);
        }
        catch (Exception)
        {
            throw new SignerAdapterException("pkcs11 mechanism call failed");
        }
    }

    /// <summary>Reports whether the backend supports <paramref name="role"/> for <paramref name="keyRef"/>.</summary>
    public bool Capability(KeyRef keyRef, string role)
    {
        Pkcs11KeySpec spec;
        try
        {
            spec = Spec(keyRef, role);
        }
        catch (SignerAdapterException)
        {
            return false;
        }

        if (spec.Mechanism is null)
        {
            return false;
        }

        List<Pkcs11Mechanism> supported;
        try
        {
            supported = SupportedMechanisms();
        }
        catch (SignerAdapterException)
        {
            return false;
        }

        var want = string.Equals(role, "classical", StringComparison.Ordinal) ? "EDDSA" : "ML_DSA";
        var found = false;
        foreach (var mechanism in supported)
        {
            if (mechanism is not null && string.Equals(mechanism.MechanismName(), want, StringComparison.Ordinal))
            {
                found = true;
                break;
            }
        }

        if (!found)
        {
            return false;
        }

        return ObjectsAvailable(spec);
    }

    /// <summary>Reports backend health by opening and closing one token session.</summary>
    public bool Health()
    {
        try
        {
            using var guard = Open();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Returns the raw public key bytes for <paramref name="keyRef"/>; fails
    /// closed with <see cref="SignerAdapterException"/> when unavailable.
    /// </summary>
    public byte[]? PublicBytes(KeyRef keyRef)
    {
        foreach (var role in new[] { "classical", "pqc" })
        {
            try
            {
                return PublicFor(keyRef, role);
            }
            catch (SignerAdapterException)
            {
                // Try the other role.
            }
        }

        throw new SignerAdapterException("PKCS#11 public key unavailable");
    }

    /// <summary>
    /// Signs <paramref name="message"/> with <paramref name="keyRef"/>; fails
    /// closed with <see cref="SignerAdapterException"/> without leaking secrets.
    /// </summary>
    public byte[]? Sign(KeyRef keyRef, byte[] message)
    {
        if (message is null || message.Length == 0)
        {
            throw new SignerAdapterException("PKCS#11 signing message must be non-empty");
        }

        Pkcs11KeySpec? selected = null;
        foreach (var role in new[] { "classical", "pqc" })
        {
            try
            {
                selected = Spec(keyRef, role);
                break;
            }
            catch (SignerAdapterException)
            {
                // Try the other role.
            }
        }

        if (selected is null || selected.Mechanism is null)
        {
            throw new SignerAdapterException("PKCS#11 key reference is not provisioned");
        }

        Pkcs11Mechanism mechanism;
        try
        {
            mechanism = BuildMechanism(_api, selected.Mechanism.Value);
        }
        catch (SignerAdapterException)
        {
            throw new SignerAdapterException("PKCS#11 signing failed");
        }

        using var guard = Open();
        try
        {
            var obj = FindObject(guard.Session, selected, "PRIVATE_KEY");
            var signature = obj.Sign(message, mechanism);
            if (signature is not null &&
                signature.Kind == Pkcs11ValueKind.Bytes &&
                signature.AsBytes() is { Length: > 0 } raw)
            {
                return raw;
            }

            throw new SignerAdapterException("PKCS#11 returned no signature");
        }
        catch (SignerAdapterException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new SignerAdapterException("PKCS#11 signing failed");
        }
    }

    private sealed class SessionGuard : IDisposable
    {
        private bool _disposed;

        public SessionGuard(IPkcs11Session session)
        {
            Session = session;
        }

        public IPkcs11Session Session { get; }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                Session.Close();
            }
            catch (Exception)
            {
                // Closing a token session is best effort, mirroring the reference.
            }
        }
    }
}
