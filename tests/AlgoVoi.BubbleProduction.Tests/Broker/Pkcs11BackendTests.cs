using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Broker;

internal sealed class FakePkcs11
{
    public object Gate { get; } = new();

    public List<Pkcs11Mechanism> Mechanisms { get; set; } = new() { Pkcs11Mechanism.Named("EDDSA") };

    public Dictionary<string, FakePkcs11Object> Objects { get; } = new(StringComparer.Ordinal);

    public Func<byte[], byte[]>? RawSigner { get; set; }

    public bool NoToken { get; set; }

    public bool SignFail { get; set; }

    public byte[] Signature { get; set; } = [1, 2, 3];

    public byte[] Point { get; set; } = [];

    public int SignCalls;

    public int Opened;

    public int Closed;

    public byte[] SignMessage(byte[] message)
    {
        lock (Gate)
        {
            SignCalls++;
            if (SignFail)
            {
                throw new InvalidOperationException("PIN=1234 TOP-SECRET");
            }

            if (RawSigner is not null)
            {
                return RawSigner(message);
            }

            return (byte[])Signature.Clone();
        }
    }
}

internal sealed class FakePkcs11Object : IPkcs11Object
{
    private readonly FakePkcs11 _fake;
    private readonly string _kind;
    private readonly long _expectedMechanism;

    public FakePkcs11Object(FakePkcs11 fake, string kind, long expectedMechanism = 0)
    {
        _fake = fake;
        _kind = kind;
        _expectedMechanism = expectedMechanism;
    }

    public Pkcs11Value GetAttribute(string attribute)
    {
        if (_kind == "PUBLIC_KEY")
        {
            if (attribute == "point")
            {
                lock (_fake.Gate)
                {
                    return Pkcs11Value.FromBytes(_fake.Point);
                }
            }

            throw new InvalidOperationException("no attr");
        }

        return Pkcs11Value.Null;
    }

    public Pkcs11Value Sign(byte[] message, Pkcs11Mechanism mechanism)
    {
        if (_kind != "PRIVATE_KEY")
        {
            return Pkcs11Value.Null;
        }

        if (mechanism.Value != _expectedMechanism)
        {
            throw new InvalidOperationException("unexpected mechanism");
        }

        return Pkcs11Value.FromBytes(_fake.SignMessage(message));
    }
}

internal sealed class FakePkcs11Session : IPkcs11Session
{
    private readonly FakePkcs11 _fake;
    private readonly FakePkcs11Token _token;

    public FakePkcs11Session(FakePkcs11 fake, FakePkcs11Token token)
    {
        _fake = fake;
        _token = token;
    }

    public IPkcs11Token? Token() => _token;

    public IReadOnlyList<IPkcs11Object> GetObjects(IReadOnlyDictionary<string, Pkcs11Value> attributes)
    {
        var klass = attributes.TryGetValue("class", out var classValue) ? classValue.AsStr() ?? string.Empty : string.Empty;
        var label = attributes.TryGetValue("label", out var labelValue) ? labelValue.AsStr() ?? string.Empty : string.Empty;
        byte[] id = attributes.TryGetValue("id", out var idValue) ? idValue.AsBytes() ?? [] : [];
        var key = $"{klass}|{label}|{Bytes.BytesToHex(id)}";
        lock (_fake.Gate)
        {
            if (_fake.Objects.TryGetValue(key, out var found))
            {
                return [found];
            }
        }

        return [];
    }

    public void Close()
    {
        lock (_fake.Gate)
        {
            _fake.Closed++;
        }
    }
}

internal sealed class FakePkcs11Token : IPkcs11Token
{
    private readonly FakePkcs11 _fake;

    public FakePkcs11Token(FakePkcs11 fake)
    {
        _fake = fake;
    }

    public IPkcs11Slot? Slot() => new FakePkcs11Slot(_fake);

    public IPkcs11Session? Open(string userPin, bool rw)
    {
        if (userPin != "1234")
        {
            throw new InvalidOperationException("bad pin");
        }

        lock (_fake.Gate)
        {
            _fake.Opened++;
        }

        return new FakePkcs11Session(_fake, new FakePkcs11Token(_fake));
    }
}

internal sealed class FakePkcs11Slot : IPkcs11Slot
{
    private readonly FakePkcs11 _fake;

    public FakePkcs11Slot(FakePkcs11 fake)
    {
        _fake = fake;
    }

    public IReadOnlyList<Pkcs11Mechanism> GetMechanisms()
    {
        lock (_fake.Gate)
        {
            return _fake.Mechanisms.ToArray();
        }
    }
}

internal sealed class FakePkcs11Lib : IPkcs11Lib
{
    private readonly FakePkcs11 _fake;

    public FakePkcs11Lib(FakePkcs11 fake)
    {
        _fake = fake;
    }

    public IReadOnlyList<IPkcs11Token> GetTokens(string tokenLabel)
    {
        lock (_fake.Gate)
        {
            if (_fake.NoToken || tokenLabel != "bubble")
            {
                return [];
            }
        }

        return [new FakePkcs11Token(_fake)];
    }
}

internal sealed class PqcSigningBackend : ISigningBackend
{
    private readonly HybridKeyPair _keypair;

    public PqcSigningBackend(HybridKeyPair keypair)
    {
        _keypair = keypair;
    }

    public bool Capability(KeyRef keyRef, string role) => role == "pqc";

    public bool Health() => true;

    public byte[]? PublicBytes(KeyRef keyRef) => _keypair.Public.Pqc;

    public byte[]? Sign(KeyRef keyRef, byte[] message)
    {
        try
        {
            return _keypair.PqcKey.Sign(message);
        }
        catch (Exception error)
        {
            throw new SignerAdapterException(error.Message);
        }
    }
}

public sealed class Pkcs11BackendTests
{
    private static Pkcs11Api TestApi() =>
        new Pkcs11Api("class", "label", "id", "point", "PUBLIC_KEY", "PRIVATE_KEY")
            .WithMechanism(value => Pkcs11Mechanism.New(value));

    private static Pkcs11KeySpec MustSpec(string label, byte[] id, string role, long? mechanism) =>
        new(label, id, role, mechanism);

    private static KeyRef MustRef(string keyId, string version) => new(keyId, version);

    private static void InstallObjects(FakePkcs11 fake, string label, string idHex, long expectedMechanism)
    {
        lock (fake.Gate)
        {
            fake.Objects[$"PUBLIC_KEY|{label}|{idHex}"] = new FakePkcs11Object(fake, "PUBLIC_KEY");
            fake.Objects[$"PRIVATE_KEY|{label}|{idHex}"] = new FakePkcs11Object(fake, "PRIVATE_KEY", expectedMechanism);
        }
    }

    private static Pkcs11TokenBackend Backend(FakePkcs11 fake, Pkcs11Api? api = null, string pin = "1234")
    {
        var spec = MustSpec("ed", [1], "classical", 4183);
        var keyRef = MustRef("ed-k1", "1");
        return new Pkcs11TokenBackend(new Pkcs11BackendOptions
        {
            ModulePath = "/fake.so",
            TokenLabel = "bubble",
            UserPin = pin,
            KeySpecs = [new Pkcs11KeySpecEntry(keyRef, spec)],
            LibLoader = _ => new FakePkcs11Lib(fake),
            Api = api ?? TestApi(),
        });
    }

    private static (Pkcs11TokenBackend Backend, FakePkcs11 Fake) BackendWith(byte[]? point)
    {
        var fake = new FakePkcs11();
        if (point is null)
        {
            var wrapped = new byte[34];
            wrapped[0] = 0x04;
            wrapped[1] = 0x20;
            for (var index = 2; index < wrapped.Length; index++)
            {
                wrapped[index] = 0x11;
            }

            fake.Point = wrapped;
        }
        else
        {
            fake.Point = point;
        }

        var backend = Backend(fake);
        InstallObjects(fake, "ed", "01", 4183);
        return (backend, fake);
    }

    private static SignerAdapterException RequireError(Action action, string want)
    {
        var error = Assert.Throws<SignerAdapterException>(action);
        Assert.Contains(want, error.Message);
        return error;
    }

    [Fact]
    public void Pkcs11CapabilityHealthAndPointDecoding()
    {
        var (backend, fake) = BackendWith(null);
        var refKey = MustRef("ed-k1", "1");
        Assert.True(backend.Capability(refKey, "classical"));
        Assert.False(backend.Capability(refKey, "pqc"));
        Assert.True(backend.Health());
        var raw = backend.PublicBytes(refKey);
        Assert.Equal(Enumerable.Repeat((byte)0x11, 32).ToArray(), raw);
        const string redacted = "PKCS11TokenBackend(<PIN, session and private objects hidden>)";
        Assert.Equal(redacted, backend.ToString());
        Assert.DoesNotContain("1234", backend.ToString());
        Assert.Equal(fake.Opened, fake.Closed);

        var (rawBackend, _) = BackendWith(Enumerable.Repeat((byte)0x22, 32).ToArray());
        Assert.Equal(Enumerable.Repeat((byte)0x22, 32).ToArray(), rawBackend.PublicBytes(refKey));

        var (missing, missingFake) = BackendWith(null);
        missingFake.NoToken = true;
        Assert.False(missing.Health());
        Assert.False(missing.Capability(refKey, "classical"));

        var (noObjects, noObjectsFake) = BackendWith(null);
        lock (noObjectsFake.Gate)
        {
            noObjectsFake.Objects.Clear();
        }

        Assert.False(noObjects.Capability(refKey, "classical"));

        var (noMechanism, noMechanismFake) = BackendWith(null);
        lock (noMechanismFake.Gate)
        {
            noMechanismFake.Mechanisms.Clear();
        }

        Assert.False(noMechanism.Capability(refKey, "classical"));

        // Session lifetime: a single health check opens and closes one session.
        var (fresh, freshFake) = BackendWith(null);
        var opened = freshFake.Opened;
        var closed = freshFake.Closed;
        Assert.True(fresh.Health());
        Assert.Equal(opened + 1, freshFake.Opened);
        Assert.Equal(closed + 1, freshFake.Closed);
    }

    [Fact]
    public void Pkcs11SignsThroughCompositeHybridSigner()
    {
        var kp = HybridKeyPair.FromPrivateSeeds(
            Enumerable.Repeat((byte)0x00, 32).ToArray(),
            Enumerable.Repeat((byte)0x11, 32).ToArray());
        var classicalPoint = new byte[2 + 32];
        classicalPoint[0] = 0x04;
        classicalPoint[1] = 0x20;
        Array.Copy(kp.Public.Classical, 0, classicalPoint, 2, 32);
        var fake = new FakePkcs11 { Point = classicalPoint };
        var signerKp = kp;
        fake.RawSigner = message => signerKp.ClassicalKey.Sign(message);
        var spec = MustSpec("ed", [1], "classical", 4183);
        var refKey = MustRef("ed-k1", "1");
        var backend = new Pkcs11TokenBackend(new Pkcs11BackendOptions
        {
            ModulePath = "/fake.so",
            TokenLabel = "bubble",
            UserPin = "1234",
            KeySpecs = [new Pkcs11KeySpecEntry(refKey, spec)],
            LibLoader = _ => new FakePkcs11Lib(fake),
            Api = TestApi(),
        });
        InstallObjects(fake, "ed", "01", 4183);

        var classicalHalf = new PKCS11SigningHalf(backend, refKey);
        var pqcRef = MustRef("pqc-k1", "1");
        var pqcHalf = new KmsSigningHalf(new PqcSigningBackend(kp), pqcRef);
        var signer = new CompositeHybridSigner("hybrid-k1", classicalHalf, pqcHalf);
        var statement = signer.Sign(Bytes.Utf8("hello"));
        Assert.Equal(ProductionCommon.ProductionSuite, statement.ObjectValue["suite_id"].StringValue);
        Assert.True(ProductionCommon.VerifySignedStatement(statement, signer.Public, 0));
        Assert.Equal(1, fake.SignCalls);
        Assert.Equal(fake.Opened, fake.Closed);
    }

    [Fact]
    public void Pkcs11FailuresFailClosedWithoutLeakingSecrets()
    {
        var (backend, fake) = BackendWith(null);
        var refKey = MustRef("ed-k1", "1");
        fake.SignFail = true;
        var error = RequireError(() => backend.Sign(refKey, [1, 2, 3]), "PKCS#11 signing failed");
        Assert.DoesNotContain("TOP-SECRET", error.Message);
        Assert.DoesNotContain("1234", error.Message);
        RequireError(() => backend.Sign(refKey, []), "PKCS#11 signing message must be non-empty");
        RequireError(() => backend.Sign(MustRef("other", "1"), [1]), "not provisioned");

        var malformed = BackendWith([0x01, 0x02]);
        RequireError(() => malformed.Backend.PublicBytes(refKey), "PKCS#11 public key unavailable");
        Assert.False(malformed.Backend.Capability(MustRef("other", "1"), "classical"));

        var emptySig = BackendWith(null);
        emptySig.Fake.Signature = [];
        RequireError(() => emptySig.Backend.Sign(refKey, [1]), "PKCS#11 returned no signature");

        // No mechanism constructor on the API: signing fails closed.
        var noApiMechanism = BackendWith(null);
        var noApiApi = new Pkcs11Api("class", "label", "id", "point", "PUBLIC_KEY", "PRIVATE_KEY");
        var noApiBackend = Backend(noApiMechanism.Fake, noApiApi);
        RequireError(() => noApiBackend.Sign(refKey, [1]), "PKCS#11 signing failed");

        // A throwing mechanism constructor is mapped fail-closed without leaking.
        var throwingFake = new FakePkcs11();
        var throwingApi = new Pkcs11Api("class", "label", "id", "point", "PUBLIC_KEY", "PRIVATE_KEY")
            .WithMechanism(_ => throw new InvalidOperationException("TOP-SECRET mechanism"));
        var throwingBackend = Backend(throwingFake, throwingApi);
        var throwingError = RequireError(() => throwingBackend.Sign(refKey, [1]), "PKCS#11 signing failed");
        Assert.DoesNotContain("TOP-SECRET", throwingError.Message);
        Assert.Equal(0, throwingFake.SignCalls);

        // A bad PIN throws inside the injected token and is mapped fail-closed.
        var badPinFake = new FakePkcs11();
        var badPinSpec = MustSpec("ed", [1], "classical", 4183);
        var badPinRef = MustRef("ed-k1", "1");
        var badPin = new Pkcs11TokenBackend(new Pkcs11BackendOptions
        {
            ModulePath = "/fake.so",
            TokenLabel = "bubble",
            UserPin = "9999",
            KeySpecs = [new Pkcs11KeySpecEntry(badPinRef, badPinSpec)],
            LibLoader = _ => new FakePkcs11Lib(badPinFake),
            Api = TestApi(),
        });
        Assert.False(badPin.Health());
        var badPinPublic = RequireError(() => badPin.PublicBytes(refKey), "PKCS#11 public key unavailable");
        Assert.DoesNotContain("9999", badPinPublic.Message);
        var badPinSign = RequireError(() => badPin.Sign(refKey, [1]), "PKCS#11 token unavailable");
        Assert.DoesNotContain("9999", badPinSign.Message);
        Assert.DoesNotContain("9999", badPin.ToString());
        Assert.Equal(0, badPinFake.Opened);
    }

    [Fact]
    public void Pkcs11ConstructorAndKeySpecValidation()
    {
        RequireError(() => MustSpec("", [1], "classical", 4183), "label must be non-empty");
        RequireError(() => MustSpec("lbl", [], "classical", 4183), "key id must be non-empty");
        RequireError(() => MustSpec("lbl", [1], "other", 4183), "role must be classical or pqc");
        var spec = MustSpec("lbl", [1], "classical", 4183);
        Assert.Equal("lbl", spec.Label);
        Assert.Equal(new byte[] { 1 }, spec.ObjectId);
        Assert.Equal("classical", spec.Role);
        Assert.Equal(4183, spec.Mechanism);

        var refKey = MustRef("k", "1");
        Pkcs11LibLoader emptyLib = _ => null;
        Pkcs11BackendOptions BaseOptions() => new()
        {
            ModulePath = "/m.so",
            TokenLabel = "bubble",
            UserPin = "1234",
            KeySpecs = [new Pkcs11KeySpecEntry(refKey, spec)],
            LibLoader = emptyLib,
            Api = TestApi(),
        };

        void ExpectBackendError(Action<Pkcs11BackendOptions> mutate, string want)
        {
            var options = BaseOptions();
            mutate(options);
            var error = Assert.Throws<SignerAdapterException>(() => new Pkcs11TokenBackend(options));
            Assert.Contains(want, error.Message);
        }

        ExpectBackendError(options => options.ModulePath = string.Empty, "module path must be non-empty");
        ExpectBackendError(options => options.TokenLabel = string.Empty, "token label must be non-empty");
        ExpectBackendError(options => options.UserPin = string.Empty, "user PIN must be non-empty");
        ExpectBackendError(options => options.KeySpecs.Clear(), "key specs must be a mapping");
        ExpectBackendError(
            options => options.KeySpecs = [new Pkcs11KeySpecEntry(null, spec)],
            "invalid PKCS#11 key spec entry");
        ExpectBackendError(
            options => options.KeySpecs = [new Pkcs11KeySpecEntry(refKey, null)],
            "invalid PKCS#11 key spec entry");
        ExpectBackendError(options => options.LibLoader = null, "native binding is not installed");
        ExpectBackendError(options => options.Api = null, "binding API is required");

        // Empty lib loader fails closed on health and capability.
        var backend = new Pkcs11TokenBackend(BaseOptions());
        Assert.False(backend.Health());
        Assert.False(backend.Capability(refKey, "classical"));
    }

    [Fact]
    public void Pkcs11MlDsaMechanismOnlyWhenSuppliedAndSupported()
    {
        var fake = new FakePkcs11
        {
            Mechanisms = [Pkcs11Mechanism.Named("ml_dsa")],
            Point = Enumerable.Repeat((byte)0x33, 32).ToArray(),
        };
        var spec = MustSpec("ml", [1], "pqc", 9999);
        var keyRef = MustRef("ml-k1", "1");
        var backend = new Pkcs11TokenBackend(new Pkcs11BackendOptions
        {
            ModulePath = "/fake.so",
            TokenLabel = "bubble",
            UserPin = "1234",
            KeySpecs = [new Pkcs11KeySpecEntry(keyRef, spec)],
            LibLoader = _ => new FakePkcs11Lib(fake),
            Api = TestApi(),
        });
        InstallObjects(fake, "ml", "01", 9999);
        Assert.True(backend.Capability(keyRef, "pqc"));
        Assert.False(backend.Capability(keyRef, "classical"));
        Assert.Equal(new byte[] { 1, 2, 3 }, backend.Sign(keyRef, [1, 2, 3]));
        Assert.Equal(Enumerable.Repeat((byte)0x33, 32).ToArray(), backend.PublicBytes(keyRef));

        // A supplied ML-DSA spec is refused when the slot only advertises EDDSA.
        var edOnlyFake = new FakePkcs11 { Point = Enumerable.Repeat((byte)0x33, 32).ToArray() };
        var edBackend = new Pkcs11TokenBackend(new Pkcs11BackendOptions
        {
            ModulePath = "/fake.so",
            TokenLabel = "bubble",
            UserPin = "1234",
            KeySpecs = [new Pkcs11KeySpecEntry(keyRef, MustSpec("ml", [1], "pqc", 9999))],
            LibLoader = _ => new FakePkcs11Lib(edOnlyFake),
            Api = TestApi(),
        });
        InstallObjects(edOnlyFake, "ml", "01", 9999);
        Assert.False(edBackend.Capability(keyRef, "pqc"));
        Assert.True(edBackend.Health());
    }

    [Fact]
    public void Pkcs11KeySpecEntryConversion()
    {
        var spec = MustSpec("ed", [1], "classical", 4183);
        var refKey = MustRef("ed-k1", "1");
        var entry = new Pkcs11KeySpecEntry(refKey, spec);
        Assert.Equal("ed-k1", entry.KeyRef?.KeyId);
        Assert.NotNull(entry.Spec);
    }
}
