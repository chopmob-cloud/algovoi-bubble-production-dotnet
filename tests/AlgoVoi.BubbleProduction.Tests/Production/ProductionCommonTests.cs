using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class ProductionCommonTests
{
    [Fact]
    public void VerifiesPythonStatement()
    {
        var pc = Section("production_common");
        var publicKey = HybridPublicKey.FromDict(Field(pc, "public"));
        var statement = Field(pc, "statement");

        Assert.True(ProductionCommon.VerifySignedStatement(statement, publicKey, 7));
        Assert.False(ProductionCommon.VerifySignedStatement(statement, publicKey, 8));
        Assert.False(ProductionCommon.VerifySignedStatement(statement, publicKey, 7, "other"));
    }

    [Fact]
    public void RoundtripAndTamper()
    {
        var pc = Section("production_common");
        var keypair = HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(pc, "classical_seed")),
            Bytes.MustHexToBytes(Str(pc, "pqc_seed")));
        var payload = Obj(
            ("action", StrValue("rotate")),
            ("era", Int(3)),
            ("note", StrValue("hi")));
        var statement = ProductionCommon.SignPayload(keypair, payload, 3);
        Assert.True(ProductionCommon.VerifySignedStatement(statement, keypair.Public, 3));

        var eraChanged = ObjWith(statement, "era", Int(4));
        Assert.False(ProductionCommon.VerifySignedStatement(eraChanged, keypair.Public, 4));

        var changedPayload = ObjWith(payload, "era", Int(4));
        var payloadChanged = ObjWith(statement, "payload", changedPayload);
        Assert.False(ProductionCommon.VerifySignedStatement(payloadChanged, keypair.Public, 3));

        var withExtra = ObjWith(statement, "extra", Int(1));
        Assert.False(ProductionCommon.VerifySignedStatement(withExtra, keypair.Public, 3));
        Assert.False(ProductionCommon.VerifySignedStatement(statement, keypair.Public, -1));
    }

    [Fact]
    public void PayloadDigestMatchesPython()
    {
        var pc = Section("production_common");
        var statement = Field(pc, "statement");
        var payload = Field(statement, "payload");
        Assert.Equal(
            Str(pc, "payload_digest"),
            ProductionCommon.PayloadDigest(payload));
    }

    [Fact]
    public void Validation()
    {
        var shortClassical = Assert.Throws<CryptoException>(() =>
            new HybridPublicKey(new byte[31], new byte[1952]));
        Assert.Equal("classical public key must be 32 bytes", shortClassical.Message);
        var shortPqc = Assert.Throws<CryptoException>(() =>
            new HybridPublicKey(new byte[32], new byte[1951]));
        Assert.Equal("ML-DSA-65 public key must be 1952 bytes", shortPqc.Message);

        var missing = Obj(("classical", StrValue("zz")));
        var missingError = Assert.Throws<CryptoException>(() => HybridPublicKey.FromDict(missing));
        Assert.Equal(
            "public key mapping must have classical and pqc",
            missingError.Message);

        var malformed = Obj(
            ("classical", StrValue("zz")),
            ("pqc", StrValue(new string('0', 3904))));
        var malformedError = Assert.Throws<CryptoException>(() =>
            HybridPublicKey.FromDict(malformed));
        Assert.Equal("malformed public key hex", malformedError.Message);

        var shortSeed = Assert.Throws<CryptoException>(() =>
            HybridKeyPair.FromPrivateSeeds(new byte[31], new byte[32]));
        Assert.Equal("classical seed must be 32 bytes", shortSeed.Message);
        var shortPqcSeed = Assert.Throws<CryptoException>(() =>
            HybridKeyPair.FromPrivateSeeds(new byte[32], new byte[31]));
        Assert.Equal("PQC seed must be 32 bytes", shortPqcSeed.Message);

        var keypair = HybridKeyPair.Generate();
        Assert.Equal(32, keypair.Public.Classical.Length);
        Assert.Equal(1952, keypair.Public.Pqc.Length);
        Assert.Contains("hidden", keypair.ToString());

        var badSuite = Assert.Throws<CryptoException>(() =>
            ProductionCommon.SignPayload(keypair, Obj(), 0, "bad suite"));
        Assert.NotNull(badSuite.Message);
        var negativeEra = Assert.Throws<CryptoException>(() =>
            ProductionCommon.SignPayload(keypair, Obj(), -1));
        Assert.NotNull(negativeEra.Message);

        var unavailable = new CryptoUnavailableException("primitive unavailable");
        Assert.IsAssignableFrom<CryptoException>(unavailable);
        Assert.Equal("primitive unavailable", unavailable.Message);
        Assert.Equal("bubble-production-v1", ProductionCommon.ProductionSuite);
        Assert.Equal("bubble-production-v1", Str(Section("production_common"), "suite_id"));
    }

    [Fact]
    public void VerifyRejectsMalformedStatements()
    {
        var pc = Section("production_common");
        var publicKey = HybridPublicKey.FromDict(Field(pc, "public"));
        var statement = Field(pc, "statement");
        const long expectedEra = 7;

        var wrongEraType = ObjWith(statement, "era", StrValue("7"));
        Assert.False(ProductionCommon.VerifySignedStatement(wrongEraType, publicKey, expectedEra));

        var emptySig = ObjWith(statement, "classical_signature", StrValue(string.Empty));
        Assert.False(ProductionCommon.VerifySignedStatement(emptySig, publicKey, expectedEra));

        var badHex = ObjWith(statement, "pqc_signature", StrValue("zz"));
        Assert.False(ProductionCommon.VerifySignedStatement(badHex, publicKey, expectedEra));

        var payloadNotMap = ObjWith(statement, "payload", CanonValue.Array());
        Assert.False(ProductionCommon.VerifySignedStatement(payloadNotMap, publicKey, expectedEra));

        var missing = ObjWithout(statement, "suite_id");
        Assert.False(ProductionCommon.VerifySignedStatement(missing, publicKey, expectedEra));

        var integralFloatEra = ObjWith(statement, "era", CanonValue.Float(7.0));
        Assert.True(ProductionCommon.VerifySignedStatement(integralFloatEra, publicKey, expectedEra));

        var otherKeypair = HybridKeyPair.Generate();
        Assert.False(ProductionCommon.VerifySignedStatement(statement, otherKeypair.Public, expectedEra));
        Assert.False(ProductionCommon.VerifySignedStatement(statement, null, expectedEra));
    }

    [Fact]
    public void FsyncDirectoryIsSafe()
    {
        ProductionCommon.FsyncDirectory(AppContext.BaseDirectory);
    }
}
