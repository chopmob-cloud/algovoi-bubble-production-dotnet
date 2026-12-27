using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class EraCustodyTests
{
    private static CanonValue WithMember(CanonValue obj, string name, CanonValue value)
    {
        var pairs = obj.ObjectValue.Select(pair =>
            new KeyValuePair<string, CanonValue>(pair.Key, pair.Key == name ? value : pair.Value));
        return CanonValue.Object(pairs);
    }

    private static (byte[][] Shards, CanonValue MetadataObject) CustodyFixture()
    {
        var custody = Fixtures.Root.GetProperty("era_custody");
        return (
            Fixtures.HexBytesList(custody.GetProperty("shards")),
            Fixtures.ToCanon(custody.GetProperty("metadata")));
    }

    [Fact]
    public void MatchesFixture()
    {
        var custody = Fixtures.Root.GetProperty("era_custody");
        var (shards, metadataObject) = CustodyFixture();
        var metadata = EraCustody.ValidateMetadataObject(metadataObject);
        Assert.Equal(EraCustody.CustodyVersion, metadata.Version);
        Assert.Equal(2, metadata.K);
        Assert.Equal(3, metadata.N);
        Assert.Equal(
            metadataObject.Get("commitments").ArrayValue.Select(item => item.StringValue).ToArray(),
            metadata.Commitments.ToArray());
        var root = EraCustody.ReconstructRoot(shards.Take(2), metadata);
        Assert.Equal(custody.GetProperty("root").GetString()!, Bytes.BytesToHex(root));

        var bad = new CustodyMetadata
        {
            Version = metadata.Version,
            K = metadata.K,
            N = metadata.N,
            Commitments = metadata.Commitments,
            RootCommitment = new string('0', 64),
        };
        var error = Assert.Throws<CustodyException>(() =>
            EraCustody.ReconstructRoot(shards.Take(2), bad));
        Assert.Equal(CustodyErrorKind.Validation, error.Kind);
        Assert.Equal("root commitment mismatch", error.Message);

        var commitments = metadataObject.Get("commitments").ArrayValue
            .Select((item, index) => index == 0 ? CanonValue.String(new string('z', 64)) : item)
            .ToArray();
        var badCommitments = WithMember(metadataObject, "commitments", CanonValue.Array(commitments));
        var commitmentError = Assert.Throws<CustodyException>(() =>
            EraCustody.ValidateMetadataObject(badCommitments));
        Assert.Contains("64-character hex strings", commitmentError.Message);

        var missingError = Assert.Throws<CustodyException>(() =>
            EraCustody.ValidateMetadataObject(CanonValue.Object()));
        Assert.Equal(
            "metadata missing keys: [version, k, n, commitments, root_commitment]",
            missingError.Message);

        var freshRoot = Enumerable.Repeat((byte)0xaa, 32).ToArray();
        var split = EraCustody.SplitRoot(freshRoot, 2, 3);
        Assert.Equal(2, split.K);
        Assert.Equal(3, split.N);
        Assert.Equal(1, split.Version);
        Assert.Equal(3, split.Shards.Count);
        Assert.Equal(freshRoot, EraCustody.ReconstructRoot(split.Shards.Skip(1), split.Metadata));
        var tampered = new[] { new byte[8], new byte[8] };
        Assert.Throws<CustodyException>(() => EraCustody.ReconstructRoot(tampered, metadata));
    }

    [Fact]
    public void MetadataRefusals()
    {
        var (_, metadata) = CustodyFixture();
        Assert.Equal(
            "unsupported custody version: 2",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "version", CanonValue.Int(2)))).Message);
        Assert.Equal(
            "metadata k/n out of range",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "k", CanonValue.Int(0)))).Message);
        Assert.Equal(
            "metadata version, k and n must be integers",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "k", CanonValue.String("2")))).Message);
        Assert.Equal(
            "metadata version, k and n must be integers",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "k", CanonValue.Float(2.0)))).Message);
        Assert.Equal(
            "metadata commitments must be a non-empty list",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "commitments", CanonValue.String("x")))).Message);
        var shorter = metadata.Get("commitments").ArrayValue.Take(2).ToArray();
        Assert.Equal(
            "metadata commitments length must equal n",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "commitments", CanonValue.Array(shorter)))).Message);
        Assert.Equal(
            "metadata root_commitment must be a 64-character hex string",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(WithMember(metadata, "root_commitment", CanonValue.Int(1)))).Message);
        Assert.Equal(
            "metadata must be a dict",
            Assert.Throws<CustodyException>(() =>
                EraCustody.ValidateMetadataObject(CanonValue.Array())).Message);

        Assert.Equal(
            "seed must be exactly 32 bytes",
            Assert.Throws<CustodyException>(() => EraCustody.SplitRoot(new byte[31], 2, 3)).Message);
        Assert.Equal(
            "require 1 <= threshold <= shares <= 255",
            Assert.Throws<CustodyException>(() => EraCustody.SplitRoot(new byte[32], 4, 3)).Message);
        Assert.Equal(
            "require 1 <= threshold <= shares <= 255",
            Assert.Throws<CustodyException>(() => EraCustody.SplitRoot(new byte[32], 0, 3)).Message);
    }

    [Fact]
    public void RootCustodyContextLifecycleAndRefusals()
    {
        var custody = Fixtures.Root.GetProperty("era_custody");
        var (shards, metadataObject) = CustodyFixture();
        var metadata = EraCustody.ValidateMetadataObject(metadataObject);
        var expectedRoot = Fixtures.HexBytes(custody, "root");

        var context = new RootCustody(shards, metadata);
        Assert.Contains("root=<redacted>", context.ToString());
        var notOpen = Assert.Throws<CustodyException>(() => context.KeyAt(1));
        Assert.Equal(CustodyErrorKind.Closed, notOpen.Kind);
        Assert.Equal("custody context is not open", notOpen.Message);
        context.Enter();
        var key = context.KeyAt(1);
        Assert.Equal(expectedRoot, key);
        var habitatDigest = Enumerable.Repeat((byte)1, 32).ToArray();
        var mlkemDigest = Enumerable.Repeat((byte)2, 32).ToArray();
        var derived = context.DeriveEraKey("bubble-production-v1", 7, habitatDigest, mlkemDigest, "era");
        Assert.Equal(
            EraKdf.DeriveEraKey(expectedRoot, "bubble-production-v1", 7, habitatDigest, mlkemDigest, "era"),
            derived);
        var sealError = Assert.Throws<CustodyException>(() =>
            context.Seal(Bytes.Utf8("x"), 1, Bytes.Utf8("h")));
        Assert.Contains("sealing under a root-derived key was removed", sealError.Message);
        var reenter = Assert.Throws<CustodyException>(() => context.Enter());
        Assert.Equal(CustodyErrorKind.Closed, reenter.Kind);
        Assert.Equal("custody context is closed or already active", reenter.Message);
        context.Exit();
        var afterExit = Assert.Throws<CustodyException>(() => context.KeyAt(1));
        Assert.Equal("custody context is not open", afterExit.Message);
        var reenterAfterExit = Assert.Throws<CustodyException>(() => context.Enter());
        Assert.Equal("custody context is closed or already active", reenterAfterExit.Message);

        var blob = BubbleLife.Seal(expectedRoot, Bytes.Utf8("hello"), 1, Bytes.Utf8("hab"));
        var opened = EraCustody.WithCustody(shards, metadata, c => c.Open(blob, 1, Bytes.Utf8("hab")));
        Assert.Equal(Bytes.Utf8("hello"), opened);
        Assert.Equal(
            Bytes.Utf8("hello"),
            EraCustody.OpenWithShares(blob, shards, metadata, 1, Bytes.Utf8("hab")));
        Assert.Throws<CustodyException>(() =>
            EraCustody.SealWithShares(Bytes.Utf8("x"), shards, metadata, 1, Bytes.Utf8("hab")));

        var badMetadata = new CustodyMetadata
        {
            Version = metadata.Version,
            K = 4,
            N = metadata.N,
            Commitments = metadata.Commitments,
            RootCommitment = metadata.RootCommitment,
        };
        var failing = new RootCustody(shards, badMetadata);
        var enterError = Assert.Throws<CustodyException>(() => failing.Enter());
        Assert.Equal(CustodyErrorKind.Validation, enterError.Kind);
        Assert.Equal(
            "custody context is closed or already active",
            Assert.Throws<CustodyException>(() => failing.Enter()).Message);
        Assert.Equal(
            "custody context is not open",
            Assert.Throws<CustodyException>(() => failing.KeyAt(1)).Message);

        var openContext = new RootCustody(shards, metadata);
        openContext.Enter();
        var lifeError = Assert.Throws<CustodyException>(() => openContext.KeyAt(0));
        Assert.Equal(CustodyErrorKind.Life, lifeError.Kind);
        Assert.Equal("epoch must be an integer >= 1 for key_at", lifeError.Message);
        openContext.Exit();
    }
}
