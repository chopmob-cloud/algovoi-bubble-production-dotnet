using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class RotationTests
{
    private sealed class Setup
    {
        public required GermlineAuthority Germline { get; init; }

        public required SomaState OldSoma { get; init; }

        public required byte[] NewRoot { get; init; }

        public required RotationPlan Plan { get; init; }

        public required HybridKeyPair OwnerKeypair { get; init; }

        public required Dictionary<string, HybridKeyPair> QuorumKeypairs { get; init; }

        public required RevocationPolicy Policy { get; init; }

        public required RotationManagerOptions Options { get; init; }

        public required CanonValue Fixture { get; init; }
    }

    private static HybridKeyPair KeypairFromSeeds(CanonValue seeds)
    {
        var list = seeds.ArrayValue;
        Assert.Equal(2, list.Count);
        return HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(list[0].StringValue),
            Bytes.MustHexToBytes(list[1].StringValue));
    }

    private static byte[][] HexShards(CanonValue value) =>
        value.ArrayValue.Select(item => Bytes.MustHexToBytes(item.StringValue)).ToArray();

    private static Setup MakeSetup(string dir, string mode)
    {
        var f = Section("rotation");
        var germline = GermlineSoma.CreateGermline(KeypairFromSeeds(Field(f, "germline_seeds")));
        var oldSoma = new SomaState(
            Bytes.MustHexToBytes(Str(f, "old_root")),
            Field(f, "generation").IntValue,
            Field(f, "era").IntValue);
        var newRoot = Bytes.MustHexToBytes(Str(f, "new_root"));
        var plan = Rotation.PlanRotation(
            oldSoma,
            newRoot,
            germline,
            new RotationPlanOptions { Reason = "rotate", Mode = mode });
        var ownerKeypair = KeypairFromSeeds(Field(f, "owner_seeds"));
        var quorumKeypairs = new Dictionary<string, HybridKeyPair>(StringComparer.Ordinal);
        var quorumPublics = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal);
        foreach (var pair in Field(f, "quorum_seeds").ObjectValue)
        {
            var keypair = KeypairFromSeeds(pair.Value);
            quorumPublics[pair.Key] = keypair.Public;
            quorumKeypairs[pair.Key] = keypair;
        }

        var policy = new RevocationPolicy(ownerKeypair.Public, quorumPublics, 2);
        var oldSplit = Field(f, "old_split");
        var newSplit = Field(f, "new_split");
        var options = new RotationManagerOptions
        {
            OldShards = HexShards(Field(oldSplit, "shards")),
            OldMetadata = Rotation.MetadataFromValue(Field(oldSplit, "metadata")),
            NewShards = HexShards(Field(newSplit, "shards")),
            NewMetadata = Rotation.MetadataFromValue(Field(newSplit, "metadata")),
            GermlinePublic = germline.Public,
            RevocationPolicy = policy,
            StatePath = Path.Combine(dir, "state.json"),
        };
        return new Setup
        {
            Germline = germline,
            OldSoma = oldSoma,
            NewRoot = newRoot,
            Plan = plan,
            OwnerKeypair = ownerKeypair,
            QuorumKeypairs = quorumKeypairs,
            Policy = policy,
            Options = options,
            Fixture = f,
        };
    }

    private static CanonValue ReadState(string path) => Canon.Loads(File.ReadAllText(path));

    private static void WriteState(string path, CanonValue state) =>
        File.WriteAllText(path, Canon.Dumps(state));

    private static RotationError RotationErr(Action action, string needle)
    {
        var error = Assert.Throws<RotationError>(action);
        Assert.True(error.Message.Contains(needle, StringComparison.Ordinal), $"error {error.Message} missing {needle}");
        return error;
    }

    private static (byte[] Blob, byte[] Habitat) OldBlobFor(Setup setup, byte[] plaintext)
    {
        var habitat = Bytes.MustHexToBytes(Str(setup.Fixture, "habitat"));
        var era = Field(setup.Fixture, "era").IntValue;
        var root = Bytes.MustHexToBytes(Str(setup.Fixture, "old_root"));
        var key = BubbleLife.KeyAt(root, era);
        var blob = BubbleLife.Seal(key, plaintext, era, habitat);
        return (blob, habitat);
    }

    private static string Repeat(string text, int count) =>
        string.Concat(Enumerable.Repeat(text, count));

    [Fact]
    public void ResumesVerifiesFinalizesRetires()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var s = MakeSetup(work, "routine");
        var f = s.Fixture;

        Assert.Equal(Str(Field(f, "plan"), "action_digest"), s.Plan.ActionDigest);
        Assert.Equal(s.OldSoma.Commitment(), s.Plan.OldCommitment);
        Assert.Equal(EraKdf.Sha256Hex(s.NewRoot), s.Plan.NewCommitment);
        var planText = s.Plan.ToString();
        Assert.Contains("new_root=<redacted>", planText);
        Assert.Contains("mode=\"routine\"", planText);
        var veto = Field(f, "veto");
        Assert.True(GermlineSoma.VerifyVeto(
            veto,
            s.Germline.Public,
            expectedActionDigest: s.Plan.ActionDigest,
            expectedEra: Field(f, "era").IntValue));

        var manager = new RotationManager(s.Plan, s.Options);
        Assert.Equal("RotationManager(<roots hidden>)", manager.ToString());
        var verified = manager.VerifyReseal();
        Assert.Equal(Field(Field(f, "verified"), "verified").IntValue, Field(verified, "verified").IntValue);
        RotationErr(
            () => manager.Finalize(new FinalizeOptions { Vetoes = [veto] }),
            "rotation vetoed by governance");
        var newSoma = manager.Finalize();
        Assert.Equal(Field(f, "era").IntValue + 1, newSoma.Era);
        Assert.Equal(Field(f, "generation").IntValue + 1, newSoma.Generation);
        Assert.Equal(s.Plan.NewCommitment, newSoma.Commitment());
        var retired = manager.RetireOldRoot();
        Assert.True(Field(retired, "retired").BoolValue);
        Assert.False(Field(retired, "old_shards_destroyed").BoolValue);
        Assert.Equal(s.Plan.OldCommitment, Str(retired, "old_commitment"));
        var again = manager.Finalize();
        Assert.Equal(newSoma.Commitment(), again.Commitment());
        var extra = new Dictionary<string, ResealItem>(StringComparer.Ordinal)
        {
            ["extra"] = new()
            {
                OldBlob = [1],
                Habitat = Bytes.MustHexToBytes(Str(f, "habitat")),
            },
        };
        RotationErr(() => manager.ResealBatch(extra, 1), "rotation is already finalized");
        var raw = File.ReadAllText(Path.Combine(work, "state.json"));
        Assert.DoesNotContain(Str(f, "old_root"), raw);
        Assert.DoesNotContain(Str(f, "new_root"), raw);
        var state = ReadState(Path.Combine(work, "state.json"));
        var wantFinal = Field(f, "state_final");
        Assert.Equal(Field(wantFinal, "items"), Field(state, "items"));
        Assert.Equal(Field(wantFinal, "expected_items"), Field(state, "expected_items"));
        Assert.Equal(Str(wantFinal, "expected_mac"), Str(state, "expected_mac"));
        Assert.True(Field(state, "finalized").BoolValue);
        Assert.True(Field(state, "retired").BoolValue);
    }

    [Fact]
    public void EmptyMacRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var statePath = Path.Combine(work, "state.json");
        var s = MakeSetup(work, "routine");
        var forged = ReadState(statePath);
        forged = ObjWith(forged, "expected_items", Arr());
        forged = ObjWith(forged, "expected_mac", StrValue(string.Empty));
        WriteState(statePath, forged);
        var manager = new RotationManager(s.Plan, s.Options);
        RotationErr(() => manager.VerifyReseal(), "unauthenticated");
        RotationErr(() => manager.Finalize(), "unauthenticated");
    }

    [Fact]
    public void LegacyDowngradeRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var statePath = Path.Combine(work, "state.json");
        var s = MakeSetup(work, "routine");
        var forged = ObjWithout(ObjWithout(ReadState(statePath), "expected_items"), "expected_mac");
        forged = ObjWith(forged, "items", ObjWithout(Field(forged, "items"), "item-1"));
        WriteState(statePath, forged);
        RotationErr(() => new RotationManager(s.Plan, s.Options), "rotation state is malformed or for another plan");
    }

    [Fact]
    public void CopiedItemEntryRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var statePath = Path.Combine(work, "state.json");
        var s = MakeSetup(work, "routine");
        var state = ReadState(statePath);
        var items = Field(state, "items");
        var item0 = Field(items, "item-0");
        state = ObjWith(state, "items", ObjWith(items, "item-1", item0));
        WriteState(statePath, state);
        var manager = new RotationManager(s.Plan, s.Options);
        var error = Assert.Throws<RotationError>(() => manager.VerifyReseal());
        Assert.True(
            error.Message.Contains("unauthenticated", StringComparison.Ordinal) ||
            error.Message.Contains("duplicated", StringComparison.Ordinal),
            $"unexpected error {error.Message}");
        var finalError = Assert.Throws<RotationError>(() => manager.Finalize());
        Assert.True(
            finalError.Message.Contains("unauthenticated", StringComparison.Ordinal) ||
            finalError.Message.Contains("duplicated", StringComparison.Ordinal),
            $"unexpected error {finalError.Message}");
    }

    [Fact]
    public void ForgedFinalizedFlagRechecks()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var statePath = Path.Combine(work, "state.json");
        var s = MakeSetup(work, "routine");
        var badMac = ReadState(statePath);
        badMac = ObjWith(badMac, "finalized", BoolValue(true));
        badMac = ObjWith(badMac, "expected_mac", StrValue(Repeat("0", 64)));
        WriteState(statePath, badMac);
        var forgedMac = new RotationManager(s.Plan, s.Options);
        RotationErr(() => forgedMac.Finalize(), "unauthenticated");
        Assert.Throws<RotationError>(() => forgedMac.RetireOldRoot());

        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var forgedFlag = ObjWith(ReadState(statePath), "finalized", BoolValue(true));
        WriteState(statePath, forgedFlag);
        var vetoed = new RotationManager(s.Plan, s.Options);
        RotationErr(
            () => vetoed.Finalize(new FinalizeOptions { Vetoes = [Field(s.Fixture, "veto")] }),
            "vetoed");
        Assert.Throws<RotationError>(() => vetoed.RetireOldRoot());
    }

    [Fact]
    public void ForgedOrTamperedStateRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        var statePath = Path.Combine(work, "state.json");

        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var s = MakeSetup(work, "routine");
        var forged = ObjWith(ReadState(statePath), "expected_items", Arr(StrValue("item-0")));
        WriteState(statePath, forged);
        var bad = new RotationManager(s.Plan, s.Options);
        RotationErr(() => bad.VerifyReseal(), "rotation expected item set is unauthenticated");
        RotationErr(() => bad.Finalize(), "rotation expected item set is unauthenticated");
        Assert.Throws<RotationError>(() => bad.RetireOldRoot());
        var entry = Field(Field(forged, "items"), "item-1");
        var data = new Dictionary<string, ResealItem>(StringComparer.Ordinal)
        {
            ["item-1"] = new()
            {
                OldBlob = Bytes.MustHexToBytes(Str(entry, "old_blob")),
                Habitat = Bytes.MustHexToBytes(Str(entry, "habitat")),
            },
        };
        RotationErr(() => bad.ResealBatch(data, 1), "rotation expected item set is unauthenticated");
        var after = ReadState(statePath);
        Assert.Equal(Arr(StrValue("item-0")), Field(after, "expected_items"));
        RotationErr(() => bad.VerifyReseal(), "rotation expected item set is unauthenticated");

        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var state = ReadState(statePath);
        var items = Field(state, "items");
        var item0 = Field(items, "item-0");
        var blob = Bytes.MustHexToBytes(Str(item0, "new_blob"));
        blob[^1] ^= 1;
        item0 = ObjWith(item0, "new_blob", StrValue(Bytes.BytesToHex(blob)));
        state = ObjWith(state, "items", ObjWith(items, "item-0", item0));
        WriteState(statePath, state);
        var tampered = new RotationManager(s.Plan, s.Options);
        var verifyError = Assert.Throws<RotationError>(() => tampered.VerifyReseal());
        Assert.True(
            verifyError.Message.Contains("unauthenticated", StringComparison.Ordinal) ||
            verifyError.Message.Contains("verification failed", StringComparison.Ordinal),
            $"unexpected error {verifyError.Message}");
        var finalError = Assert.Throws<RotationError>(() => tampered.Finalize());
        Assert.True(
            finalError.Message.Contains("unauthenticated", StringComparison.Ordinal) ||
            finalError.Message.Contains("verification failed", StringComparison.Ordinal),
            $"unexpected error {finalError.Message}");
        Assert.Throws<RotationError>(() => tampered.RetireOldRoot());

        var otherRoot = Enumerable.Repeat((byte)9, 32).ToArray();
        var otherPlan = Rotation.PlanRotation(
            s.OldSoma,
            otherRoot,
            s.Germline,
            new RotationPlanOptions { Reason = "rotate", Mode = string.Empty });
        var otherSplit = EraCustody.SplitRoot(otherRoot, 2, 3);
        var otherOptions = new RotationManagerOptions
        {
            OldShards = s.Options.OldShards,
            OldMetadata = s.Options.OldMetadata,
            NewShards = otherSplit.Shards,
            NewMetadata = otherSplit.Metadata,
            GermlinePublic = s.Options.GermlinePublic,
            RevocationPolicy = s.Options.RevocationPolicy,
            StatePath = s.Options.StatePath,
        };
        RotationErr(
            () => new RotationManager(otherPlan, otherOptions),
            "rotation state is malformed or for another plan");
        var mismatchOptions = new RotationManagerOptions
        {
            OldShards = s.Options.OldShards,
            OldMetadata = s.Options.OldMetadata,
            NewShards = otherSplit.Shards,
            NewMetadata = otherSplit.Metadata,
            GermlinePublic = s.Options.GermlinePublic,
            RevocationPolicy = s.Options.RevocationPolicy,
            StatePath = Path.Combine(dir.Path, "mismatch-state.json"),
        };
        RotationErr(
            () => new RotationManager(s.Plan, mismatchOptions),
            "rotation new shards do not match the approved root");
        File.WriteAllText(statePath, "{not json");
        RotationErr(() => new RotationManager(s.Plan, s.Options), "rotation state is unreadable");
    }

    [Fact]
    public void FinalizedBranchRechecksApprovalAndResealData()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Directory.CreateDirectory(work);
        var s = MakeSetup(work, "routine");
        var otherKeypair = HybridKeyPair.Generate();
        var otherGermline = GermlineSoma.CreateGermline(otherKeypair);
        var otherApproval = GermlineSoma.ApproveRotation(otherGermline, s.OldSoma, s.NewRoot, "rotate");
        var otherDigest = GermlineSoma.ApprovalDigest(otherApproval);
        var badPlan = new RotationPlan(s.OldSoma, s.NewRoot, otherApproval, "routine", otherDigest);
        var recItem = Field(Field(Field(s.Fixture, "state_final"), "items"), "item-0");
        var oldBlob = Bytes.MustHexToBytes(Str(recItem, "old_blob"));
        var habitat = Bytes.MustHexToBytes(Str(recItem, "habitat"));
        var manager = new RotationManager(badPlan, s.Options);
        var data = new Dictionary<string, ResealItem>(StringComparer.Ordinal)
        {
            ["item-0"] = new() { OldBlob = oldBlob, Habitat = habitat },
        };
        var done = manager.ResealBatch(data, 1);
        Assert.Equal(new[] { "item-0" }, done);
        var statePath = Path.Combine(work, "state.json");
        WriteState(statePath, ObjWith(ReadState(statePath), "finalized", BoolValue(true)));
        var reloaded = new RotationManager(badPlan, s.Options);
        RotationErr(() => reloaded.Finalize(), "approval signature is invalid");
        Assert.Throws<RotationError>(() => reloaded.RetireOldRoot());

        var goodOptions = new RotationManagerOptions
        {
            OldShards = s.Options.OldShards,
            OldMetadata = s.Options.OldMetadata,
            NewShards = s.Options.NewShards,
            NewMetadata = s.Options.NewMetadata,
            GermlinePublic = s.Options.GermlinePublic,
            RevocationPolicy = s.Options.RevocationPolicy,
            StatePath = Path.Combine(dir.Path, "good-state.json"),
        };
        var good = new RotationManager(s.Plan, goodOptions);
        Assert.Equal(new[] { "item-0" }, good.ResealBatch(data, 1));
        var flipped = (byte[])oldBlob.Clone();
        flipped[^1] ^= 1;
        var flippedData = new Dictionary<string, ResealItem>(StringComparer.Ordinal)
        {
            ["item-0"] = new() { OldBlob = flipped, Habitat = habitat },
        };
        RotationErr(
            () => good.ResealBatch(flippedData, 1),
            "rotation existing item does not match supplied data");

        var otherRoot = Enumerable.Repeat((byte)9, 32).ToArray();
        var otherSplit = EraCustody.SplitRoot(otherRoot, 2, 3);
        var badOldOptions = new RotationManagerOptions
        {
            OldShards = otherSplit.Shards,
            OldMetadata = otherSplit.Metadata,
            NewShards = s.Options.NewShards,
            NewMetadata = s.Options.NewMetadata,
            GermlinePublic = s.Options.GermlinePublic,
            RevocationPolicy = s.Options.RevocationPolicy,
            StatePath = Path.Combine(dir.Path, "bad-old-state.json"),
        };
        RotationErr(
            () => new RotationManager(s.Plan, badOldOptions),
            "rotation old shards do not match the plan");
    }

    [Fact]
    public void ProtoItemPersistsReloadsVerifies()
    {
        using var dir = new Fixtures.TempDirectory();
        var s = MakeSetup(dir.Path, "revocation");
        var manager = new RotationManager(s.Plan, s.Options);
        var (oldBlob, habitat) = OldBlobFor(s, Bytes.Utf8("payload-proto"));
        var data = new Dictionary<string, ResealItem>(StringComparer.Ordinal)
        {
            ["__proto__"] = new() { OldBlob = oldBlob, Habitat = habitat },
        };
        Assert.Equal(new[] { "__proto__" }, manager.ResealBatch(data, 1));
        Assert.Equal(1, Field(manager.VerifyReseal(), "verified").IntValue);
        var statePath = dir.Join("state.json");
        var state = ReadState(statePath);
        Assert.True(Field(state, "items").ObjectValue.ContainsKey("__proto__"));
        var reloaded = new RotationManager(s.Plan, s.Options);
        Assert.Equal(1, Field(reloaded.VerifyReseal(), "verified").IntValue);
        var tampered = ReadState(statePath);
        var items = Field(tampered, "items");
        var entry = Field(items, "__proto__");
        var blob = Bytes.MustHexToBytes(Str(entry, "new_blob"));
        blob[^1] ^= 1;
        entry = ObjWith(entry, "new_blob", StrValue(Bytes.BytesToHex(blob)));
        tampered = ObjWith(tampered, "items", ObjWith(items, "__proto__", entry));
        WriteState(statePath, tampered);
        var bad = new RotationManager(s.Plan, s.Options);
        RotationErr(() => bad.VerifyReseal(), "unauthenticated");
    }

    [Fact]
    public void RevocationNeedsSignedProofs()
    {
        using var dir = new Fixtures.TempDirectory();
        var s = MakeSetup(dir.Path, "revocation");
        Assert.Equal(Str(Field(s.Fixture, "resumed_plan"), "action_digest"), s.Plan.ActionDigest);
        var manager = new RotationManager(s.Plan, s.Options);
        var (oldBlob, habitat) = OldBlobFor(s, Bytes.Utf8("payload-rev"));
        var data = new Dictionary<string, ResealItem>(StringComparer.Ordinal)
        {
            ["item-0"] = new() { OldBlob = oldBlob, Habitat = habitat },
        };
        RotationErr(() => manager.ResealBatch(data, 0), "batch_size must be a positive int");
        Assert.Empty(manager.ResealBatch(new Dictionary<string, ResealItem>(), 1));
        Assert.Equal(new[] { "item-0" }, manager.ResealBatch(data, 1));
        Assert.Equal(1, Field(manager.VerifyReseal(), "verified").IntValue);
        RotationErr(() => manager.RetireOldRoot(), "old root cannot be retired before finalize");
        RotationErr(() => manager.Finalize(), "revocation requires signed owner authorization");

        var era = Field(s.Fixture, "era").IntValue;
        var veto = GermlineSoma.SignVeto(s.Germline, s.Plan.ActionDigest, era, "cannot block revocation");
        RotationErr(
            () => manager.Finalize(new FinalizeOptions
            {
                Vetoes = [veto],
                OwnerApproval = true,
                RevocationQuorum = true,
            }),
            "not caller booleans");
        var ownerProof = Rotation.SignOwnerAuthorization(s.OwnerKeypair, s.Plan, "owner approves");
        var quorumProofs = new List<CanonValue>();
        foreach (var signer in new[] { "q1", "q2" })
        {
            quorumProofs.Add(Rotation.SignQuorumAuthorization(s.QuorumKeypairs[signer], s.Plan, signer, "quorum approves"));
        }

        RotationErr(
            () => manager.Finalize(new FinalizeOptions
            {
                Vetoes = [veto],
                OwnerAuthorization = ownerProof,
            }),
            "revocation requires signed quorum authorizations");
        var forgedOwner = Rotation.SignOwnerAuthorization(HybridKeyPair.Generate(), s.Plan, "forged");
        RotationErr(
            () => manager.Finalize(new FinalizeOptions
            {
                Vetoes = [veto],
                OwnerAuthorization = forgedOwner,
                QuorumAuthorizations = CanonValue.Array(quorumProofs),
            }),
            "revocation owner authorization is invalid");
        RotationErr(
            () => manager.Finalize(new FinalizeOptions
            {
                Vetoes = [veto],
                OwnerAuthorization = ownerProof,
                QuorumAuthorizations = CanonValue.Array(quorumProofs.Take(1)),
            }),
            "revocation quorum authorization threshold not met");
        RotationErr(
            () => manager.Finalize(new FinalizeOptions
            {
                Vetoes = [veto],
                OwnerAuthorization = ownerProof,
                QuorumAuthorizations = CanonValue.Array(quorumProofs[0], quorumProofs[0]),
            }),
            "revocation quorum authorization duplicates a signer");
        RotationErr(
            () => manager.Finalize(new FinalizeOptions
            {
                Vetoes = [veto],
                OwnerAuthorization = ownerProof,
                QuorumAuthorizations = StrValue("not-a-sequence"),
            }),
            "revocation quorum authorizations must be a sequence");
        var newSoma = manager.Finalize(new FinalizeOptions
        {
            Vetoes = [veto],
            OwnerAuthorization = ownerProof,
            QuorumAuthorizations = CanonValue.Array(quorumProofs),
        });
        Assert.Equal(s.Plan.NewCommitment, newSoma.Commitment());
        Assert.Equal(era + 1, newSoma.Era);
        var retired = manager.RetireOldRoot();
        Assert.True(Field(retired, "retired").BoolValue);
    }

    [Fact]
    public void PolicyAndConstructorValidation()
    {
        using var dir = new Fixtures.TempDirectory();
        var s = MakeSetup(dir.Path, "routine");
        var ownerPublic = s.OwnerKeypair.Public;
        var one = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal) { ["q1"] = ownerPublic };
        var empty = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal);
        var badId = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal) { ["bad id"] = ownerPublic };
        var duplicate = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal)
        {
            ["q1"] = ownerPublic,
            ["q2"] = ownerPublic,
        };
        RotationErr(() => new RevocationPolicy(null, one, 1), "owner_public must be a HybridPublicKey");
        RotationErr(() => new RevocationPolicy(ownerPublic, empty, 1), "quorum_publics must be a non-empty map");
        RotationErr(() => new RevocationPolicy(ownerPublic, badId, 1), "signer id is invalid");
        RotationErr(() => new RevocationPolicy(ownerPublic, one, 2), "threshold is invalid");
        RotationErr(() => new RevocationPolicy(ownerPublic, duplicate, 1), "must be distinct");
        RotationErr(
            () => Rotation.PlanRotation(
                s.OldSoma,
                new byte[31],
                s.Germline,
                new RotationPlanOptions { Reason = "x", Mode = string.Empty }),
            "new_root must be exactly 32 bytes");
        RotationErr(
            () => Rotation.PlanRotation(
                s.OldSoma,
                s.NewRoot,
                s.Germline,
                new RotationPlanOptions { Reason = "x", Mode = "bogus" }),
            "mode must be routine or revocation");
        var routineManager = new RotationManager(s.Plan, s.Options);
        RotationErr(() => routineManager.Finalize(), "rotation has no re-sealed items");
        RotationErr(() => routineManager.RetireOldRoot(), "old root cannot be retired before finalize");
        RotationErr(
            () => Rotation.SignOwnerAuthorization(s.OwnerKeypair, s.Plan, "x"),
            "revocation authorization requires a revocation plan");
        RotationErr(
            () => Rotation.SignQuorumAuthorization(s.QuorumKeypairs["q1"], s.Plan, "bad id", "x"),
            "revocation authorization requires a revocation plan");
    }

    [Fact]
    public void ResumesBatchesAfterRestartAndIsIdempotent()
    {
        using var dir = new Fixtures.TempDirectory();
        var s = MakeSetup(dir.Path, "routine");
        var data = new Dictionary<string, ResealItem>(StringComparer.Ordinal);
        foreach (var id in new[] { "item-0", "item-1" })
        {
            var plaintext = Bytes.MustHexToBytes(Str(Field(s.Fixture, "plaintexts"), id));
            var (oldBlob, habitat) = OldBlobFor(s, plaintext);
            data[id] = new ResealItem { OldBlob = oldBlob, Habitat = habitat };
        }

        var manager = new RotationManager(s.Plan, s.Options);
        Assert.Equal(new[] { "item-0" }, manager.ResealBatch(data, 1));
        var state = ReadState(dir.Join("state.json"));
        Assert.Single(Field(state, "items").ObjectValue);
        var resumed = new RotationManager(s.Plan, s.Options);
        Assert.Equal(new[] { "item-1" }, resumed.ResealBatch(data, 1));
        Assert.Empty(resumed.ResealBatch(data, 5));
        Assert.Equal(2, Field(resumed.VerifyReseal(), "verified").IntValue);
        var newSoma = resumed.Finalize();
        Assert.Equal(s.Plan.NewCommitment, newSoma.Commitment());
        Assert.Equal(s.OldSoma.Era + 1, newSoma.Era);
        Assert.Equal(s.OldSoma.Generation + 1, newSoma.Generation);
        var retired = resumed.RetireOldRoot();
        Assert.True(Field(retired, "retired").BoolValue);
        Assert.False(Field(retired, "old_shards_destroyed").BoolValue);
        var stateText = File.ReadAllText(dir.Join("state.json"));
        Assert.DoesNotContain(Str(s.Fixture, "old_root"), stateText);
        Assert.DoesNotContain(Str(s.Fixture, "new_root"), stateText);
        var finalState = ReadState(dir.Join("state.json"));
        var items = Field(finalState, "items").ObjectValue;
        Assert.Equal(2, items.Count);
        var newVault = dir.Join("state.json.vault");
        var newMetadata = Rotation.MetadataFromValue(Field(Field(s.Fixture, "new_split"), "metadata"));
        var newShards = HexShards(Field(Field(s.Fixture, "new_split"), "shards"));
        foreach (var pair in items)
        {
            var blob = Bytes.MustHexToBytes(Str(pair.Value, "new_blob"));
            var habitat = Bytes.MustHexToBytes(Str(pair.Value, "habitat"));
            var opened = EraVault.OpenWithShares(blob, newVault, newShards, newMetadata, newSoma.Era, habitat);
            Assert.Equal(Str(Field(s.Fixture, "plaintexts"), pair.Key), Bytes.BytesToHex(opened));
        }
    }

    [Fact]
    public async Task ConcurrentStateWritesKeepConsistentState()
    {
        using var dir = new Fixtures.TempDirectory();
        var s = MakeSetup(dir.Path, "routine");
        var data = new Dictionary<string, ResealItem>(StringComparer.Ordinal);
        foreach (var id in new[] { "item-0", "item-1" })
        {
            var plaintext = Bytes.MustHexToBytes(Str(Field(s.Fixture, "plaintexts"), id));
            var (oldBlob, habitat) = OldBlobFor(s, plaintext);
            data[id] = new ResealItem { OldBlob = oldBlob, Habitat = habitat };
        }

        var manager = new RotationManager(s.Plan, s.Options);
        var tasks = Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() => manager.ResealBatch(data, 1)))
            .ToArray();
        await Task.WhenAll(tasks);
        var resealed = tasks.SelectMany(task => task.Result).Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "item-0", "item-1" }, resealed);
        Assert.Equal(2, Field(manager.VerifyReseal(), "verified").IntValue);
        var state = ReadState(dir.Join("state.json"));
        Assert.Equal(2, Field(state, "items").ObjectValue.Count);
        Assert.Equal(2, Field(state, "expected_items").ArrayValue.Count);
    }

    [Fact]
    public void MalformedStateItemsRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var statePath = Path.Combine(work, "state.json");
        var s = MakeSetup(work, "routine");
        var state = ReadState(statePath);
        var items = Field(state, "items");
        var item0 = ObjWith(Field(items, "item-0"), "old_blob", StrValue("zz"));
        state = ObjWith(state, "items", ObjWith(items, "item-0", item0));
        WriteState(statePath, state);
        RotationErr(() => new RotationManager(s.Plan, s.Options), "rotation state item is malformed");
    }

    [Fact]
    public void UnknownKeysAndDuplicateExpectedItemsRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("rotation");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var statePath = Path.Combine(work, "state.json");
        var s = MakeSetup(work, "routine");
        var state = ObjWith(ReadState(statePath), "extra", Int(1));
        WriteState(statePath, state);
        RotationErr(() => new RotationManager(s.Plan, s.Options), "rotation state is malformed or for another plan");

        Fixtures.CopyDirAll(Fixtures.FixtureDir("rotation"), work);
        var duplicate = ObjWith(
            ReadState(statePath),
            "expected_items",
            Arr(StrValue("item-0"), StrValue("item-0")));
        WriteState(statePath, duplicate);
        RotationErr(() => new RotationManager(s.Plan, s.Options), "rotation state is malformed or for another plan");
    }

    [Fact]
    public void PolicyOptionThresholdBoundsAndSignerTokens()
    {
        using var dir = new Fixtures.TempDirectory();
        var s = MakeSetup(dir.Path, "routine");
        var one = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal)
        {
            ["q1"] = s.Policy.OwnerPublic,
        };
        Assert.Throws<RotationError>(() => new RevocationPolicy(s.Policy.OwnerPublic, one, 0));
        Assert.Throws<RotationError>(() => new RevocationPolicy(s.Policy.OwnerPublic, one, null));
        var signerIds = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal)
        {
            ["_bad"] = s.Policy.OwnerPublic,
        };
        Assert.Throws<RotationError>(() => new RevocationPolicy(s.Policy.OwnerPublic, signerIds, 1));
    }
}
