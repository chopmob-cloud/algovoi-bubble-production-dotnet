using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class CompositeSignerTests
{
    private sealed class TestBackend : ISigningBackend
    {
        public byte[] PubBytes { get; set; } = [];
        public string? Role { get; set; }
        public Func<KeyRef, string, bool>? CapFn { get; set; }
        public Func<bool>? HealthFn { get; set; }
        public Func<KeyRef, byte[]?>? PubFn { get; set; }
        public Func<KeyRef, byte[], byte[]?>? SignFn { get; set; }
        public Func<byte[], byte[]>? ClassicalSign { get; set; }
        public Func<byte[], byte[]>? PqcSign { get; set; }

        public bool Capability(KeyRef keyRef, string role) =>
            CapFn is not null ? CapFn(keyRef, role) : Role is null || role == Role;

        public bool Health() => HealthFn is not null ? HealthFn() : true;

        public byte[]? PublicBytes(KeyRef keyRef) =>
            PubFn is not null ? PubFn(keyRef) : PubBytes;

        public byte[]? Sign(KeyRef keyRef, byte[] message)
        {
            if (SignFn is not null)
            {
                return SignFn(keyRef, message);
            }

            if (ClassicalSign is not null)
            {
                return ClassicalSign(message);
            }

            if (PqcSign is not null)
            {
                return PqcSign(message);
            }

            throw new SignerAdapterException("no test signer configured");
        }
    }

    private static TestBackend BackendFor(HybridKeyPair keypair, string half)
    {
        if (half == "classical")
        {
            return new TestBackend
            {
                PubBytes = keypair.Public.Classical,
                Role = "classical",
                ClassicalSign = message => keypair.ClassicalKey.Sign(message),
            };
        }

        return new TestBackend
        {
            PubBytes = keypair.Public.Pqc,
            Role = "pqc",
            PqcSign = message => keypair.PqcKey.Sign(message),
        };
    }

    private static void ExpectSignerError(Action action, string contains)
    {
        var error = Assert.Throws<SignerAdapterException>(action);
        Assert.Contains(contains, error.Message);
    }

    private static HybridKeyPair FixtureKeypair(CanonValue section) =>
        HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(section, "classical_seed")),
            Bytes.MustHexToBytes(Str(section, "pqc_seed")));

    [Fact]
    public void CompositeMatchesPython()
    {
        var c = Section("composite_signer");
        var keypair = FixtureKeypair(c);
        var keyRef = new KeyRef("comp-1", "1");
        var classical = new PKCS11SigningHalf(BackendFor(keypair, "classical"), keyRef);
        var pqc = new KmsSigningHalf(BackendFor(keypair, "pqc"), keyRef);
        var composite = new CompositeHybridSigner("comp-1", classical, pqc);

        Assert.Equal(Canon.Dumps(Field(c, "public")), Canon.Dumps(composite.Public.ToCanon()));
        Assert.True(composite.Health());
        Assert.Equal("CompositeHybridSigner(<provider handles and private material hidden>)", composite.ToString());
        Assert.Equal("comp-1", composite.KeyId);
        Assert.Equal(keyRef, composite.KeyRef);
        Assert.Equal(SignerAdapter.SignerAlgorithm, composite.AlgorithmId);

        var message = Bytes.MustHexToBytes(Str(c, "message"));
        var statement = composite.Sign(message);
        Assert.Equal(0, Field(statement, "era").IntValue);
        Assert.Equal(
            Bytes.BytesToHex(message),
            Field(Field(statement, "payload"), "message_hex").StringValue);
        var fixtureStatement = Field(c, "statement");
        Assert.Equal(
            Str(fixtureStatement, "classical_signature"),
            Str(statement, "classical_signature"));
        Assert.Equal(
            Canon.Dumps(Field(fixtureStatement, "payload")),
            Canon.Dumps(Field(statement, "payload")));
        Assert.True(Bool(c, "statement_valid"));
        Assert.True(ProductionCommon.VerifySignedStatement(fixtureStatement, composite.Public, 0));
        Assert.True(ProductionCommon.VerifySignedStatement(statement, composite.Public, 0));

        var halfMessage = Encoding.UTF8.GetBytes("composite half message");
        Assert.True(classical.Health());
        Assert.True(pqc.Health());
        Assert.NotEmpty(classical.Sign(halfMessage));
        Assert.NotEmpty(pqc.Sign(halfMessage));
    }

    [Fact]
    public void CompositeRefusals()
    {
        var keypair = HybridKeyPair.Generate();
        var keyRef = new KeyRef("comp-1", "1");
        var baseClassical = new BackendSigningHalf(
            BackendFor(keypair, "classical"),
            keyRef,
            new HalfConfig("classical", 32));
        var basePqc = new BackendSigningHalf(
            BackendFor(keypair, "pqc"),
            keyRef,
            new HalfConfig("pqc", 1952));
        Assert.True(baseClassical.Health());
        Assert.True(basePqc.Health());

        var classical = new PKCS11SigningHalf(BackendFor(keypair, "classical"), keyRef);
        var pqc = new KmsSigningHalf(BackendFor(keypair, "pqc"), keyRef);

        ExpectSignerError(
            () => new PKCS11SigningHalf(BackendFor(keypair, "classical"), keyRef, "bogus"),
            "PKCS#11 half role must be");
        ExpectSignerError(
            () => new KmsSigningHalf(BackendFor(keypair, "pqc"), keyRef, "bogus"),
            "KMS half role must be");
        ExpectSignerError(
            () => new CompositeHybridSigner("comp-1", pqc, classical),
            "classical half has the wrong role");
        ExpectSignerError(
            () => new CompositeHybridSigner("comp-1", classical, classical),
            "PQC half has the wrong role");
        ExpectSignerError(
            () => new CompositeHybridSigner("comp-1", null, pqc),
            "both halves must be SigningHalf instances");
        ExpectSignerError(
            () => new CompositeHybridSigner("bad id!", classical, pqc),
            "key_id must be a bounded token");

        var badClassical = new BackendSigningHalf(
            new TestBackend { PubBytes = new byte[32] },
            keyRef,
            new HalfConfig("classical", 32));
        var badPqc = new BackendSigningHalf(
            new TestBackend { PubBytes = new byte[32] },
            keyRef,
            new HalfConfig("pqc", 32));
        ExpectSignerError(
            () => new CompositeHybridSigner("comp-1", badClassical, badPqc),
            "hybrid public key is invalid");

        var capFalse = BackendFor(keypair, "classical");
        capFalse.CapFn = (_, _) => false;
        ExpectSignerError(
            () => new PKCS11SigningHalf(capFalse, keyRef),
            "does not support the required half");

        var capThrows = BackendFor(keypair, "classical");
        capThrows.CapFn = (_, _) => throw new InvalidOperationException("caps exploded");
        ExpectSignerError(
            () => new PKCS11SigningHalf(capThrows, keyRef),
            "capability check failed");

        var wrongLen = BackendFor(keypair, "classical");
        wrongLen.PubFn = _ => new byte[31];
        ExpectSignerError(
            () => new PKCS11SigningHalf(wrongLen, keyRef),
            "public key has wrong length");

        var unavailablePub = BackendFor(keypair, "classical");
        unavailablePub.PubFn = _ => throw new SignerAdapterException("no key");
        ExpectSignerError(
            () => new PKCS11SigningHalf(unavailablePub, keyRef),
            "public key unavailable");

        ExpectSignerError(
            () => baseClassical.Sign(Array.Empty<byte>()),
            "half signing message must be non-empty bytes");

        var failingSign = BackendFor(keypair, "classical");
        failingSign.SignFn = (_, _) => throw new SignerAdapterException("hsm gone");
        var failingHalf = new BackendSigningHalf(
            failingSign,
            keyRef,
            new HalfConfig("classical", 32));
        ExpectSignerError(
            () => failingHalf.Sign(Encoding.UTF8.GetBytes("message")),
            "signing provider unavailable");

        var sickBackend = BackendFor(keypair, "classical");
        sickBackend.HealthFn = () => false;
        var sickClassical = new PKCS11SigningHalf(sickBackend, keyRef);
        var sick = new CompositeHybridSigner("comp-1", sickClassical, pqc);
        Assert.False(sick.Health());
        ExpectSignerError(
            () => sick.Sign(Encoding.UTF8.GetBytes("message")),
            "sign provider unavailable");

        var healthy = new CompositeHybridSigner("comp-1", classical, pqc);
        ExpectSignerError(
            () => healthy.Sign(Array.Empty<byte>()),
            "message must be non-empty bytes");

        var panickingSign = BackendFor(keypair, "classical");
        panickingSign.SignFn = (_, _) => throw new InvalidOperationException("sign exploded");
        var panickingHalf = new BackendSigningHalf(
            panickingSign,
            keyRef,
            new HalfConfig("classical", 32));
        ExpectSignerError(
            () => panickingHalf.Sign(Encoding.UTF8.GetBytes("message")),
            "signing provider unavailable");

        var shortPqc = new BackendSigningHalf(
            new TestBackend { PubBytes = new byte[32], Role = "pqc" },
            keyRef,
            new HalfConfig("pqc", 32));
        ExpectSignerError(
            () => new CompositeHybridSigner("comp-1", baseClassical, shortPqc),
            "hybrid public key is invalid");
    }
}
