using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class ChainContextTests
{
    private const string AlgorandGenesisId = "mainnet-v1.0";
    private const string AlgorandGenesisHash = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=";
    private const string VoiGenesisId = "voimain-v1.0";
    private const string VoiGenesisHash = "r20fSQI8gWe/kFZziNonSPCXLwcQmH/nxROvnnueWOk=";
    private const string ZeroHashB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    [Fact]
    public void MatchesPythonFixture()
    {
        var chainContext = Fixtures.Root.GetProperty("chain_context");
        Assert.Equal(
            Fixtures.Hex(chainContext, "evm_sepolia"),
            Bytes.BytesToHex(ChainContext.MakeHabitatDigestEvm(11155111, "sepolia")));
        Assert.Equal(
            Fixtures.Hex(chainContext, "evm_ethereum"),
            Bytes.BytesToHex(ChainContext.MakeHabitatDigestEvm(1, "ethereum")));
        Assert.Equal(
            Fixtures.Hex(chainContext, "named_near"),
            Bytes.BytesToHex(ChainContext.MakeHabitatDigestNamed("near:mainnet")));
    }

    [Fact]
    public void EvmAndNamedRefusalsMatchReference()
    {
        var zero = Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigestEvm(0, "x"));
        Assert.Equal("chain_id must be a positive integer, got 0", zero.Message);
        Assert.Equal(
            "name must be a non-empty string without null bytes",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigestEvm(1, "bad\0name")).Message);
        Assert.Equal(
            "name must be a non-empty string without null bytes",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigestEvm(1, string.Empty)).Message);
        Assert.Equal(
            "canonical_name must be a non-empty string",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigestNamed(string.Empty)).Message);
        Assert.Equal(
            "canonical_name must not contain null bytes",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigestNamed("bad\0name")).Message);

        // u64 chain ids above long.MaxValue remain representable.
        Assert.Equal(32, ChainContext.MakeHabitatDigestEvm(ulong.MaxValue, "large").Length);
        Assert.Equal(32, ChainContext.MakeHabitatDigestNamed("near:mainnet").Length);
        Assert.NotEqual(
            ChainContext.MakeHabitatDigestEvm(1, "ethereum"),
            ChainContext.MakeHabitatDigestEvm(1, "ethereum2"));
    }

    [Fact]
    public void GenesisFactoryMatchesPythonReference()
    {
        var digest = ChainContext.MakeHabitatDigest("test-v1.0", ZeroHashB64);
        Assert.Equal(32, digest.Length);
        Assert.Equal(digest, ChainContext.MakeHabitatDigest("test-v1.0", ZeroHashB64));
        Assert.NotEqual(digest, ChainContext.MakeHabitatDigest("other-v1.0", ZeroHashB64));

        Assert.Contains(
            "is not valid base64",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("x-v1.0", "not-b64!!!")).Message);
        var shortError = Assert.Throws<ChainContextException>(() =>
            ChainContext.MakeHabitatDigest("x-v1.0", "AAAAAAAAAAAAAAAAAAAAAA=="));
        Assert.Equal("genesis hash must decode to 32 bytes, got 16", shortError.Message);
        Assert.Equal(
            "genesis_id must be a non-empty string",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest(string.Empty, ZeroHashB64)).Message);
        Assert.Contains(
            "must not contain null bytes",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("main\0net-v1.0", ZeroHashB64)).Message);
        Assert.Equal(
            "genesis_hash_b64 is not valid base64: empty input",
            Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("x-v1.0", string.Empty)).Message);

        var malformed = AlgorandGenesisHash[..10] + "!!!" + AlgorandGenesisHash[10..];
        Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("x-v1.0", malformed));
        Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("x-v1.0", AlgorandGenesisHash + "\n"));
        Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("x-v1.0", "AAAA"));

        Assert.Equal(2, ChainContext.ReservedGenesisIds.Length);
        foreach (var tag in new[] { "evm", "named" })
        {
            Assert.Contains(tag, ChainContext.ReservedGenesisIds);
            var reserved = Assert.Throws<ChainContextException>(() =>
                ChainContext.MakeHabitatDigest(tag, ZeroHashB64));
            Assert.Contains("reserved as a domain tag", reserved.Message);
        }

        // Cross-factory preimages are refused through the reserved tags.
        var rawEvm = Bytes.ConcatBytes(Bytes.UInt64BE(1), [0], Enumerable.Repeat((byte)'n', 23).ToArray());
        Assert.Throws<ChainContextException>(() =>
            ChainContext.MakeHabitatDigest("evm", Bytes.Base64Encode(rawEvm)));
        var rawNamed = Bytes.Base64Encode(Enumerable.Repeat((byte)'n', 32).ToArray());
        Assert.Throws<ChainContextException>(() => ChainContext.MakeHabitatDigest("named", rawNamed));

        var algorand = ChainContext.MakeHabitatDigest(AlgorandGenesisId, AlgorandGenesisHash);
        var voi = ChainContext.MakeHabitatDigest(VoiGenesisId, VoiGenesisHash);
        Assert.Equal(32, algorand.Length);
        Assert.Equal(32, voi.Length);
        Assert.NotEqual(algorand, voi);
    }

    [Fact]
    public void IsolatesEraKeysAcrossHabitats()
    {
        var secret = new byte[32];
        Array.Fill(secret, (byte)0x42);
        var mlkem = new byte[32];
        var algorand = ChainContext.MakeHabitatDigest(AlgorandGenesisId, AlgorandGenesisHash);
        var voi = ChainContext.MakeHabitatDigest(VoiGenesisId, VoiGenesisHash);

        var algorandKey = EraKdf.DeriveEraKey(secret, "bubble-avm-pqc-v1", 0, algorand, mlkem, "seal");
        var voiKey = EraKdf.DeriveEraKey(secret, "bubble-avm-pqc-v1", 0, voi, mlkem, "seal");
        Assert.NotEqual(algorandKey, voiKey);

        var avmSuiteKey = EraKdf.DeriveEraKey(secret, "bubble-avm-pqc-v1", 0, algorand, mlkem, "seal");
        var agilitySuiteKey = EraKdf.DeriveEraKey(secret, "bubble-agility-pqc-v1", 0, algorand, mlkem, "seal");
        Assert.NotEqual(avmSuiteKey, agilitySuiteKey);
    }
}
