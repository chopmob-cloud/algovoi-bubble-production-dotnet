using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class SignerAdapterTests
{
    private static void ExpectSignerError(Action action, string contains)
    {
        var error = Assert.Throws<SignerAdapterException>(action);
        Assert.Contains(contains, error.Message);
    }

    [Fact]
    public void MatchesPython()
    {
        var s = Section("signer_adapter");
        var keypair = HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(s, "classical_seed")),
            Bytes.MustHexToBytes(Str(s, "pqc_seed")));
        var keyId = Str(s, "key_id");
        var keyVersion = Str(s, "key_version");
        var signer = new SoftwareSigner(keyId, keypair, keyVersion);

        Assert.Equal(keyId, signer.KeyId);
        Assert.Equal(keyId, signer.KeyRef.KeyId);
        Assert.Equal(keyVersion, signer.KeyRef.Version);
        Assert.Equal(SignerAdapter.SignerAlgorithm, signer.AlgorithmId);
        Assert.Equal(Str(s, "algorithm_id"), signer.AlgorithmId);
        Assert.Equal(Canon.Dumps(Field(s, "public")), Canon.Dumps(signer.Public.ToCanon()));
        Assert.True(signer.Health());
        Assert.Equal("SoftwareSigner(<private material hidden>)", signer.ToString());

        var message = Bytes.MustHexToBytes(Str(s, "message"));
        var statement = signer.Sign(message);
        var fixtureStatement = Field(s, "statement");
        Assert.Equal(
            Str(fixtureStatement, "classical_signature"),
            Str(statement, "classical_signature"));
        Assert.Equal(0, Field(statement, "era").IntValue);
        Assert.Equal(
            Canon.Dumps(Field(fixtureStatement, "payload")),
            Canon.Dumps(Field(statement, "payload")));
        Assert.True(ProductionCommon.VerifySignedStatement(fixtureStatement, signer.Public, 0));
        Assert.True(ProductionCommon.VerifySignedStatement(statement, signer.Public, 0));
    }

    [Fact]
    public void Refusals()
    {
        var s = Section("signer_adapter");
        var keypair = HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(s, "classical_seed")),
            Bytes.MustHexToBytes(Str(s, "pqc_seed")));
        var signer = new SoftwareSigner("key-1", keypair);

        ExpectSignerError(() => signer.Sign(Array.Empty<byte>()), "message must be non-empty bytes");
        ExpectSignerError(() => signer.Sign(null), "message must be non-empty bytes");
        ExpectSignerError(
            () => new SoftwareSigner("bad id!", keypair),
            "key_id must be a bounded token");
        ExpectSignerError(
            () => new SoftwareSigner("key-1", keypair, new string('x', 33)),
            "key version must be a bounded token");
        ExpectSignerError(
            () => new SoftwareSigner("key-1", null),
            "signer keypair must be a HybridKeyPair");
        ExpectSignerError(() => new KeyRef("-bad"), "key_id must be a bounded token");
        ExpectSignerError(() => new KeyRef("key-1", string.Empty), "key version must be a bounded token");

        var defaultVersion = new SoftwareSigner("key-1", keypair);
        Assert.Equal("1", defaultVersion.KeyRef.Version);
        Assert.Equal(new KeyRef("key-1", "1"), defaultVersion.KeyRef);
        Assert.Equal(new KeyRef("key-1", "1").GetHashCode(), defaultVersion.KeyRef.GetHashCode());
        Assert.NotEqual(new KeyRef("key-1", "2"), defaultVersion.KeyRef);

        var longOk = new string('a', 64);
        var longBad = new string('a', 65);
        Assert.NotNull(new KeyRef(longOk));
        ExpectSignerError(() => new KeyRef(longBad), "key_id must be a bounded token");
        var versionOk = new string('a', 32);
        var versionBad = new string('a', 33);
        Assert.NotNull(new KeyRef("key-1", versionOk));
        ExpectSignerError(() => new KeyRef("key-1", versionBad), "key version must be a bounded token");
        Assert.NotNull(new KeyRef("A0_.:-z"));
    }
}
