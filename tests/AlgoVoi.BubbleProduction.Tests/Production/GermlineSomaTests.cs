using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class GermlineSomaTests
{
    private static HybridKeyPair KeypairFromFixture(CanonValue pc) =>
        HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(pc, "classical_seed")),
            Bytes.MustHexToBytes(Str(pc, "pqc_seed")));

    private static CanonValue MutatePayload(CanonValue statement, string key, CanonValue value) =>
        ObjWith(statement, "payload", ObjWith(Field(statement, "payload"), key, value));

    [Fact]
    public void OpensPythonApprovalAndRotates()
    {
        var g = Section("germline_soma");
        var pc = Section("production_common");
        var fixturePublic = HybridPublicKey.FromDict(Field(g, "germline_public"));
        var keypair = KeypairFromFixture(pc);
        var germline = GermlineSoma.CreateGermline(keypair);
        Assert.Equal(Field(g, "germline_public"), germline.Public.ToCanon());
        Assert.Equal("GermlineAuthority(<governance key hidden>)", germline.ToString());

        var randomRoot = GermlineSoma.CreateSomaRoot();
        Assert.Equal(32, randomRoot.Length);

        var soma = GermlineSoma.CreateSoma(
            Bytes.MustHexToBytes(Str(g, "soma_root")),
            IntValue(g, "era"),
            IntValue(g, "generation"));
        var era = IntValue(g, "era");
        Assert.Equal(IntValue(g, "generation"), soma.Generation);
        Assert.Equal(era, soma.Era);
        Assert.Equal(Str(g, "commitment"), soma.Commitment());
        Assert.Equal(Str(g, "era_key"), Bytes.BytesToHex(soma.EraKey()));
        Assert.Equal(Str(g, "era_key"), Bytes.BytesToHex(soma.EraKey(era)));
        Assert.Equal(
            Str(g, "era_key"),
            Bytes.BytesToHex(BubbleLife.KeyAt(soma.Root, era)));

        var newRoot = Bytes.MustHexToBytes(Str(g, "new_root"));
        var approval = GermlineSoma.ApproveRotation(germline, soma, newRoot, "rotating the soma");
        var fixtureApproval = Field(g, "approval");
        Assert.Equal(Field(fixtureApproval, "payload"), Field(approval, "payload"));
        Assert.Equal(
            Field(fixtureApproval, "classical_signature"),
            Field(approval, "classical_signature"));
        Assert.Equal(ProductionCommon.ProductionSuite, Str(approval, "suite_id"));
        Assert.Equal(Str(g, "approval_digest"), GermlineSoma.ApprovalDigest(approval));
        Assert.Equal(Str(g, "approval_digest"), GermlineSoma.ApprovalDigest(fixtureApproval));
        Assert.Throws<GermlineSomaException>(() => GermlineSoma.ApprovalDigest(StrValue("nope")));

        Assert.True(ProductionCommon.VerifySignedStatement(approval, fixturePublic, era));
        Assert.True(ProductionCommon.VerifySignedStatement(
            fixtureApproval,
            fixturePublic,
            era,
            ProductionCommon.ProductionSuite));

        var rotated = GermlineSoma.ApplyRotation(soma, fixtureApproval, newRoot, fixturePublic);
        var fixtureRotated = Field(g, "rotated");
        Assert.Equal(IntValue(fixtureRotated, "generation"), rotated.Generation);
        Assert.Equal(IntValue(fixtureRotated, "era"), rotated.Era);
        Assert.Equal(Str(fixtureRotated, "commitment"), rotated.Commitment());
        Assert.Equal(
            Str(fixtureRotated, "era_key"),
            Bytes.BytesToHex(rotated.EraKey()));
        Assert.Equal(
            Str(fixtureRotated, "era_key"),
            Bytes.BytesToHex(rotated.EraKey(rotated.Era)));
        Assert.Equal(newRoot, rotated.Root);
        Assert.Equal(
            Str(g, "era_key"),
            Bytes.BytesToHex(BubbleLife.KeyAt(soma.Root, era)));

        var freshRotated = GermlineSoma.ApplyRotation(soma, approval, newRoot, germline.Public);
        Assert.Equal(IntValue(fixtureRotated, "era"), freshRotated.Era);
        Assert.Equal(IntValue(fixtureRotated, "generation"), freshRotated.Generation);
    }

    [Fact]
    public void RotationRefusals()
    {
        var g = Section("germline_soma");
        var pc = Section("production_common");
        var keypair = KeypairFromFixture(pc);
        var germline = GermlineSoma.CreateGermline(keypair);
        var era = IntValue(g, "era");
        var generation = IntValue(g, "generation");
        var somaRoot = Bytes.MustHexToBytes(Str(g, "soma_root"));
        var soma = new SomaState(somaRoot, generation, era);
        var newRoot = Bytes.MustHexToBytes(Str(g, "new_root"));
        var approval = Field(g, "approval");

        var err = Assert.Throws<RotationException>(() =>
            GermlineSoma.ApplyRotation(soma, approval, somaRoot, germline.Public));
        Assert.Contains("new soma root does not match", err.Message);

        var rootErr = Assert.Throws<GermlineSomaException>(() =>
            GermlineSoma.ApplyRotation(soma, approval, new byte[31], germline.Public));
        Assert.Contains("new soma root", rootErr.Message);

        Assert.Contains(
            "unsupported approval type",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(soma, approval, newRoot, germline.Public, "other")).Message);
        var otherGermline = GermlineSoma.CreateGermline();
        Assert.Contains(
            "signature is invalid",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(soma, approval, newRoot, otherGermline.Public)).Message);
        var older = new SomaState(somaRoot, generation, era - 1);
        Assert.Contains(
            "signature is invalid",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(older, approval, newRoot, germline.Public)).Message);
        var tampered = MutatePayload(approval, "generation", Int(99));
        Assert.Contains(
            "signature is invalid",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(soma, tampered, newRoot, germline.Public)).Message);
        var wrongSuite = MutatePayload(approval, "type", StrValue("other"));
        Assert.Contains(
            "signature is invalid",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(soma, wrongSuite, newRoot, germline.Public)).Message);

        Assert.Contains(
            "reason",
            Assert.Throws<GermlineSomaException>(() =>
                GermlineSoma.ApproveRotation(germline, soma, newRoot, "  ")).Message);
        Assert.Contains(
            "reason",
            Assert.Throws<GermlineSomaException>(() =>
                GermlineSoma.ApproveRotation(
                    germline,
                    soma,
                    newRoot,
                    new string('x', GermlineSoma.MaxReasonLen + 1))).Message);
        Assert.Contains(
            "new soma root",
            Assert.Throws<GermlineSomaException>(() =>
                GermlineSoma.ApproveRotation(germline, soma, new byte[33], "ok")).Message);

        var rotated = GermlineSoma.ApplyRotation(soma, approval, newRoot, germline.Public);
        Assert.Contains(
            "signature is invalid",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(rotated, approval, newRoot, germline.Public)).Message);
        var otherSoma = new SomaState(
            GermlineSoma.CreateSomaRoot(),
            soma.Generation,
            soma.Era);
        Assert.Contains(
            "different old soma",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(otherSoma, approval, newRoot, germline.Public)).Message);
        Assert.Contains(
            "unsupported approval type",
            Assert.Throws<RotationException>(() =>
                GermlineSoma.ApplyRotation(
                    soma,
                    approval,
                    newRoot,
                    germline.Public,
                    "operational-sign")).Message);
    }

    [Fact]
    public void Veto()
    {
        var g = Section("germline_soma");
        var pc = Section("production_common");
        var keypair = KeypairFromFixture(pc);
        var germline = GermlineSoma.CreateGermline(keypair);
        var fixturePublic = HybridPublicKey.FromDict(Field(g, "germline_public"));
        var digest = Str(g, "veto_action_digest");
        var fixtureVeto = Field(g, "veto");
        var era = IntValue(Field(fixtureVeto, "payload"), "era");

        var veto = GermlineSoma.SignVeto(germline, digest, era, "veto action");
        Assert.Equal(Field(fixtureVeto, "classical_signature"), Field(veto, "classical_signature"));
        Assert.Equal(Field(fixtureVeto, "payload"), Field(veto, "payload"));
        Assert.True(GermlineSoma.VerifyVeto(fixtureVeto, fixturePublic));
        Assert.True(GermlineSoma.VerifyVeto(veto, fixturePublic));
        Assert.True(GermlineSoma.VerifyVeto(fixtureVeto, fixturePublic, digest, null));
        Assert.True(GermlineSoma.VerifyVeto(fixtureVeto, fixturePublic, null, era));
        Assert.False(GermlineSoma.VerifyVeto(fixtureVeto, fixturePublic, new string('0', 64), null));
        Assert.False(GermlineSoma.VerifyVeto(fixtureVeto, fixturePublic, null, era + 1));

        var tampered = MutatePayload(fixtureVeto, "reason", StrValue("changed"));
        Assert.False(GermlineSoma.VerifyVeto(tampered, fixturePublic));
        var extra = MutatePayload(fixtureVeto, "extra", Int(1));
        Assert.False(GermlineSoma.VerifyVeto(extra, fixturePublic));
        var changedStatement = ObjWith(fixtureVeto, "era", Int(era + 1));
        Assert.False(GermlineSoma.VerifyVeto(changedStatement, fixturePublic));
        Assert.False(GermlineSoma.VerifyVeto(StrValue("nope"), fixturePublic));
        Assert.False(GermlineSoma.VerifyVeto(Field(g, "approval"), fixturePublic));
        var otherGermline = GermlineSoma.CreateGermline();
        Assert.False(GermlineSoma.VerifyVeto(fixtureVeto, otherGermline.Public));

        Assert.Contains(
            "action_digest",
            Assert.Throws<GermlineSomaException>(() =>
                GermlineSoma.SignVeto(germline, new string('A', 64), era, "veto")).Message);
        Assert.Contains(
            "era must be",
            Assert.Throws<GermlineSomaException>(() =>
                GermlineSoma.SignVeto(germline, digest, 0, "veto")).Message);
        Assert.Contains(
            "reason",
            Assert.Throws<GermlineSomaException>(() =>
                GermlineSoma.SignVeto(germline, digest, era, " ")).Message);
    }

    [Fact]
    public void StateValidation()
    {
        var g = Section("germline_soma");
        var root = Bytes.MustHexToBytes(Str(g, "soma_root"));
        Assert.Contains(
            "32 bytes",
            Assert.Throws<GermlineSomaException>(() => new SomaState(new byte[31], 0, 1)).Message);
        Assert.Contains(
            "generation",
            Assert.Throws<GermlineSomaException>(() => new SomaState(root, -1, 1)).Message);
        Assert.Contains(
            "era must be",
            Assert.Throws<GermlineSomaException>(() => new SomaState(root, 0, 0)).Message);
        var soma = new SomaState(root, 0, 2);
        Assert.Contains(
            "era must be",
            Assert.Throws<GermlineSomaException>(() => soma.EraKey(0)).Message);

        var callerRoot = (byte[])root.Clone();
        var copied = new SomaState(callerRoot, 0, 1);
        Assert.Equal(Str(g, "commitment"), copied.Commitment());
        callerRoot[0] ^= 0xff;
        Assert.Equal(Str(g, "commitment"), copied.Commitment());
        var exposed = copied.Root;
        exposed[0] ^= 0xff;
        Assert.Equal(Str(g, "commitment"), copied.Commitment());
        Assert.Equal(root, copied.Root);
        Assert.NotEqual(copied.Root, exposed);
    }

    [Fact]
    public void RandomRootAndCustodySplit()
    {
        var first = GermlineSoma.CreateSoma();
        var second = GermlineSoma.CreateSoma();
        Assert.Equal(32, first.Root.Length);
        Assert.NotEqual(first.Root, second.Root);
        Assert.NotEqual(first.Commitment(), second.Commitment());

        var root = GermlineSoma.CreateSomaRoot();
        var split = EraCustody.SplitRoot(root, 2, 3);
        Assert.Equal(
            root,
            EraCustody.ReconstructRoot(split.Shards.Take(2).ToArray(), split.Metadata));
        var soma4 = new SomaState(root, 0, 4);
        Assert.Equal(
            Bytes.BytesToHex(BubbleLife.KeyAt(root, 4)),
            Bytes.BytesToHex(soma4.EraKey()));
    }

    private static long IntValue(CanonValue obj, string key) => Field(obj, key).IntValue;
}
