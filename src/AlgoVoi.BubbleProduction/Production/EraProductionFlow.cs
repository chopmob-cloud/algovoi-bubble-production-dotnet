using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised when a complete ERA production flow or profile is refused.</summary>
public sealed class EraFlowException : Exception
{
    public EraFlowException(string message) : base(message)
    {
    }
}

/// <summary>One named flow check.</summary>
public sealed record EraFlowCheck(string Name, bool Ok);

/// <summary>Complete ERA production flow report.</summary>
public sealed class EraFlowReport
{
    /// <summary>Creates a flow report.</summary>
    public EraFlowReport(
        bool ok,
        IReadOnlyList<EraFlowCheck> checks,
        long initialGeneration,
        long rotatedGeneration,
        long initialEra,
        long rotatedEra,
        long threshold,
        long shares,
        IReadOnlyList<string>? profileRefusals = null)
    {
        Ok = ok;
        Checks = checks;
        InitialGeneration = initialGeneration;
        RotatedGeneration = rotatedGeneration;
        InitialEra = initialEra;
        RotatedEra = rotatedEra;
        Threshold = threshold;
        Shares = shares;
        ProfileRefusals = profileRefusals ?? [];
    }

    /// <summary>True only when every check passed.</summary>
    public bool Ok { get; }

    /// <summary>Named checks in execution order.</summary>
    public IReadOnlyList<EraFlowCheck> Checks { get; }

    /// <summary>Initial soma generation.</summary>
    public long InitialGeneration { get; }

    /// <summary>Rotated soma generation.</summary>
    public long RotatedGeneration { get; }

    /// <summary>Initial era.</summary>
    public long InitialEra { get; }

    /// <summary>Rotated era.</summary>
    public long RotatedEra { get; }

    /// <summary>Profile threshold.</summary>
    public long Threshold { get; }

    /// <summary>Profile share count.</summary>
    public long Shares { get; }

    /// <summary>Profile refusal list (empty on a complete flow).</summary>
    public IReadOnlyList<string> ProfileRefusals { get; }

    /// <summary>Returns the fixture-compatible mapping shape.</summary>
    public CanonValue ToDict() => CanonValue.Object(
        ("ok", CanonValue.Bool(Ok)),
        ("checks", CanonValue.Array(Checks.Select(check => CanonValue.Object(
            ("name", CanonValue.String(check.Name)),
            ("ok", CanonValue.Bool(check.Ok)))))),
        ("initial_generation", CanonValue.Int(InitialGeneration)),
        ("rotated_generation", CanonValue.Int(RotatedGeneration)),
        ("initial_era", CanonValue.Int(InitialEra)),
        ("rotated_era", CanonValue.Int(RotatedEra)),
        ("threshold", CanonValue.Int(Threshold)),
        ("shares", CanonValue.Int(Shares)),
        ("profile_refusals", CanonValue.Array(ProfileRefusals.Select(CanonValue.String))));
}

/// <summary>Options for <see cref="EraProductionFlow.RunEraFlow(ProductionProfile?, EraFlowOptions?)"/>.</summary>
public sealed class EraFlowOptions
{
    /// <summary>Optional habitat; defaults to <c>flow-habitat</c> when absent.</summary>
    public byte[]? Habitat { get; init; }

    /// <summary>Optional payload; defaults to the reference flow payload when absent.</summary>
    public byte[]? Payload { get; init; }

    /// <summary>Optional era; defaults to 1 when absent.</summary>
    public long? Era { get; init; }

    /// <summary>Optional terminal custodian used to add the terminal vault checks.</summary>
    public EraDestroyCustodian? TerminalCustodian { get; init; }
}

/// <summary>
/// Complete ERA flow wired through the production overlays: profile gate,
/// threshold root split, custodians and surfacing, amphibious quorum, ERA key
/// derivation and seal/open, germline-approved rotation, new split and
/// re-seal, old/new domain separation and ERA store shred refusal.
/// </summary>
public static class EraProductionFlow
{
    private const string DefaultHabitat = "flow-habitat";
    private const string DefaultPayload = "complete ERA production flow payload";

    /// <summary>Runs the complete ERA production flow from a parsed profile.</summary>
    public static EraFlowReport RunEraFlow(ProductionProfile? profile, EraFlowOptions? options = null)
    {
        ValidateFlowInputs(options);
        if (profile is null)
        {
            throw new EraFlowException("production profile refused: profile must be a mapping");
        }

        return RunCore(profile, options);
    }

    /// <summary>Runs the complete ERA production flow from an untyped profile mapping.</summary>
    public static EraFlowReport RunEraFlow(CanonValue? profile, EraFlowOptions? options = null)
    {
        ValidateFlowInputs(options);
        if (profile is null)
        {
            throw new EraFlowException("production profile refused: profile must be a mapping");
        }

        ProductionProfile parsed;
        try
        {
            parsed = ProductionProfile.FromValue(profile);
        }
        catch (ProductionPolicyException ex)
        {
            throw new EraFlowException($"production profile refused: {ex.Message}");
        }

        return RunCore(parsed, options);
    }

    /// <summary>Asserts that a typed flow report is ok.</summary>
    public static void AssertEraFlow(EraFlowReport? report)
    {
        if (report is not null && report.Ok)
        {
            return;
        }

        string detail;
        if (report is null)
        {
            detail = "invalid report";
        }
        else
        {
            var failed = string.Join(
                ", ",
                report.Checks.Where(check => !check.Ok).Select(check => check.Name));
            detail = failed.Length == 0 ? "not ok" : failed;
        }

        throw new EraFlowException($"ERA production flow refused: {detail}");
    }

    /// <summary>Asserts that an untyped flow report mapping is ok, failing closed.</summary>
    public static void AssertEraFlowValue(CanonValue? report)
    {
        if (report is null || report.Kind != CanonKind.Object)
        {
            throw new EraFlowException("ERA production flow refused: invalid report");
        }

        var fields = report.ObjectValue;
        if (!fields.TryGetValue("ok", out var okValue) ||
            okValue.Kind != CanonKind.Bool ||
            !fields.TryGetValue("checks", out var checksValue) ||
            checksValue.Kind != CanonKind.Array)
        {
            throw new EraFlowException("ERA production flow refused: invalid report");
        }

        if (okValue.BoolValue)
        {
            return;
        }

        var failed = new List<string>();
        foreach (var check in checksValue.ArrayValue)
        {
            if (check.Kind != CanonKind.Object)
            {
                continue;
            }

            var checkFields = check.ObjectValue;
            var checkOk = checkFields.TryGetValue("ok", out var checkOkValue) &&
                checkOkValue.Kind == CanonKind.Bool &&
                checkOkValue.BoolValue;
            if (!checkOk)
            {
                var name = checkFields.TryGetValue("name", out var nameValue) &&
                    nameValue.Kind == CanonKind.String
                    ? nameValue.StringValue
                    : string.Empty;
                failed.Add(name);
            }
        }

        var detail = failed.Count == 0 ? "not ok" : string.Join(", ", failed);
        throw new EraFlowException($"ERA production flow refused: {detail}");
    }

    private static void ValidateFlowInputs(EraFlowOptions? options)
    {
        var habitat = options?.Habitat ?? Bytes.Utf8(DefaultHabitat);
        var payload = options?.Payload ?? Bytes.Utf8(DefaultPayload);
        if (habitat.Length == 0)
        {
            throw new EraFlowException("habitat must be non-empty bytes");
        }

        if (payload.Length == 0)
        {
            throw new EraFlowException("payload must be non-empty bytes");
        }
    }

    private static EraFlowReport RunCore(ProductionProfile parsed, EraFlowOptions? options)
    {
        var habitat = options?.Habitat ?? Bytes.Utf8(DefaultHabitat);
        var payload = options?.Payload ?? Bytes.Utf8(DefaultPayload);
        var era = options?.Era ?? 1;
        var terminalCustodian = options?.TerminalCustodian;
        if (habitat.Length == 0)
        {
            throw new EraFlowException("habitat must be non-empty bytes");
        }

        if (payload.Length == 0)
        {
            throw new EraFlowException("payload must be non-empty bytes");
        }

        var k = parsed.Threshold.K;
        var n = parsed.Threshold.N;
        if (k < 2 || n < 2)
        {
            throw new EraFlowException("complete flow requires threshold and share count >= 2");
        }

        if (parsed.Providers.Count == 0)
        {
            throw new EraFlowException(
                "production profile refused: providers must be a non-empty bounded list");
        }

        if (era < 1)
        {
            throw new EraFlowException("era must be an integer >= 1");
        }

        if (era > BubbleLife.LifeMaxEpoch)
        {
            throw new EraFlowException("era exceeds supported maximum");
        }

        var checks = new List<EraFlowCheck>();
        TempVault? vaultDir = null;
        TempVault? rotatedVaultDir = null;
        TempVault? terminalDir = null;
        try
        {
            var germline = GermlineSoma.CreateGermline();
            var soma = GermlineSoma.CreateSoma(era: era);
            var somaRoot = soma.Root;
            var split = EraCustody.SplitRoot(somaRoot, k, n);
            var ki = split.K;
            var ni = split.N;
            var topology = BuildTopology(parsed, split);
            var profileReport = ProductionProfileValidator.Validate(parsed, topology);
            if (!profileReport.Ok)
            {
                throw new EraFlowException(
                    "production profile refused: " + string.Join(", ", profileReport.Refusals));
            }

            Push(checks, "production_profile_ready", true);

            var shards = split.Shards;
            var commitments = split.Commitments;
            var metadata = split.Metadata;
            Push(
                checks,
                "root_split_matches_metadata",
                split.K == ki &&
                split.N == ni &&
                shards.Count == ni &&
                commitments.Count == ni &&
                metadata.K == ki &&
                metadata.N == ni &&
                string.Equals(metadata.RootCommitment, split.RootCommitment, StringComparison.Ordinal));
            Push(
                checks,
                "below_threshold_refused",
                RaisesCustodyValidation(() =>
                    EraCustody.ReconstructRoot(shards.Take(ki - 1).ToArray(), metadata)));
            var tampered = (byte[])shards[0].Clone();
            tampered[^1] ^= 1;
            var tamperedShards = new List<byte[]> { tampered };
            tamperedShards.AddRange(shards.Skip(1).Take(ki - 1));
            Push(
                checks,
                "tampered_shard_refused",
                RaisesCustodyValidation(() =>
                    EraCustody.ReconstructRoot(tamperedShards.ToArray(), metadata)));
            var reconstructed = EraCustody.ReconstructRoot(shards.Take(ki).ToArray(), metadata);
            Push(
                checks,
                "reconstruct_matches_soma_root",
                Bytes.ConstantTimeEqual(reconstructed, somaRoot));

            var habitatDigest = SHA256.HashData(habitat);
            var ctDigest = SHA256.HashData(Bytes.Utf8("flow-ct"));
            const string suiteId = "bubble-production-flow-v1";
            const string purpose = "era";
            var somaEraKey = soma.EraKey(era);
            var lifeKey = BubbleLife.KeyAt(somaRoot, era);
            EraCustody.WithCustody(shards.Take(ki).ToArray(), metadata, custody =>
            {
                var eraKey = custody.KeyAt(era);
                Push(
                    checks,
                    "era_key_matches_soma_and_bubble_life",
                    Bytes.ConstantTimeEqual(eraKey, somaEraKey) &&
                    Bytes.ConstantTimeEqual(eraKey, lifeKey));
                var derived = custody.DeriveEraKey(suiteId, era, habitatDigest, ctDigest, purpose);
                var expectedDerived = EraKdf.DeriveEraKey(
                    somaRoot,
                    suiteId,
                    era,
                    habitatDigest,
                    ctDigest,
                    purpose);
                var otherHabitat = SHA256.HashData(Bytes.Utf8("other-habitat"));
                var otherCt = SHA256.HashData(Bytes.Utf8("other-ct"));
                var altered =
                    !Bytes.ConstantTimeEqual(
                        custody.DeriveEraKey("other-suite", era, habitatDigest, ctDigest, purpose),
                        derived) &&
                    !Bytes.ConstantTimeEqual(
                        custody.DeriveEraKey(suiteId, era + 1, habitatDigest, ctDigest, purpose),
                        derived) &&
                    !Bytes.ConstantTimeEqual(
                        custody.DeriveEraKey(suiteId, era, otherHabitat, ctDigest, purpose),
                        derived) &&
                    !Bytes.ConstantTimeEqual(
                        custody.DeriveEraKey(suiteId, era, habitatDigest, otherCt, purpose),
                        derived) &&
                    !Bytes.ConstantTimeEqual(
                        custody.DeriveEraKey(suiteId, era, habitatDigest, ctDigest, "other-purpose"),
                        derived);
                Push(
                    checks,
                    "era_kdf_fields_bound",
                    Bytes.ConstantTimeEqual(derived, expectedDerived) && altered);
                return 0;
            });

            vaultDir = new TempVault("bubble-era-flow-vault-");
            var vaultStore = vaultDir.Path;
            var keyShards = shards.Take(ki).ToArray();
            var sealedBlob = EraVault.SealWithShares(
                payload,
                vaultStore,
                keyShards,
                metadata,
                era,
                habitat);
            var opened = EraVault.OpenWithShares(
                sealedBlob,
                vaultStore,
                keyShards,
                metadata,
                era,
                habitat);
            Push(checks, "era_seal_open_round_trip", Bytes.ConstantTimeEqual(opened, payload));
            var wrongEraRefused = RaisesLifeOrVault(() =>
                EraVault.OpenWithShares(sealedBlob, vaultStore, keyShards, metadata, era + 1, habitat));
            var wrongHabitatRefused = RaisesLifeOrVault(() =>
                EraVault.OpenWithShares(
                    sealedBlob,
                    vaultStore,
                    keyShards,
                    metadata,
                    era,
                    Bytes.Utf8("wrong-habitat")));
            Push(
                checks,
                "wrong_era_and_habitat_refused",
                wrongEraRefused && wrongHabitatRefused);
            var otherRoot = GermlineSoma.CreateSomaRoot();
            var otherSplit = EraCustody.SplitRoot(otherRoot, k, n);
            var crossRootRefused = RaisesLifeOrVault(() =>
                EraVault.OpenWithShares(
                    sealedBlob,
                    vaultStore,
                    otherSplit.Shards.Take(ki).ToArray(),
                    otherSplit.Metadata,
                    era,
                    habitat));
            Push(checks, "cross_root_open_refused", crossRootRefused);

            var payloadDigest = EraKdf.Sha256Hex(payload);
            var quorum = FlowQuorum(
                payloadDigest,
                era,
                k,
                n,
                "flow-action",
                "flow-action-nonce");
            if (!(quorum.PositiveOk && quorum.PhasesBind))
            {
                throw new EraFlowException("action quorum refused");
            }

            Push(
                checks,
                "quorum_requires_both_phases",
                quorum.PositiveOk && quorum.PhasesBind && quorum.RegistryLength == ni);

            var entries = FlowCustodians(commitments);
            var surfacingReport = FlowSurface(entries, era);
            Push(
                checks,
                "surfacing_complete_for_era",
                surfacingReport.Ok && surfacingReport.Missing.Count == 0);
            var partialRegistry = entries.ToDictionary(
                entry => entry.Custodian.CustodianId,
                entry => entry.Custodian,
                StringComparer.Ordinal);
            var partialMonitor = new SurfacingMonitor(partialRegistry, true);
            foreach (var entry in entries.Take(entries.Count - 1))
            {
                partialMonitor.Submit(
                    Surfacing.MakeSurfacingRecord(entry.Custodian, entry.KeyPair, era, 1),
                    FlowAnchor);
            }

            var partialReport = partialMonitor.Evaluate(era);
            var expectedMissing = "d" + n.ToString(CultureInfo.InvariantCulture);
            var noDestroyMethod =
                typeof(SurfacingMonitor).GetMethod(
                    "destroy",
                    BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static) is null &&
                typeof(SurfacingMonitor).GetMethod(
                    "Destroy",
                    BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static) is null;
            Push(
                checks,
                "missing_surfacing_quarantines_without_destroying",
                !partialReport.Ok &&
                partialReport.Missing.Count == 1 &&
                string.Equals(partialReport.Missing[0], expectedMissing, StringComparison.Ordinal) &&
                partialReport.Quarantined.SequenceEqual(partialReport.Missing, StringComparer.Ordinal) &&
                partialReport.RequiresRotation &&
                !partialReport.SharesDestroyed &&
                partialReport.DestructionIndependent &&
                noDestroyMethod);

            var newRoot = GermlineSoma.CreateSomaRoot();
            var approval = GermlineSoma.ApproveRotation(
                germline,
                soma,
                newRoot,
                "complete flow rotation");
            var rotationDigest = EraKdf.Sha256Hex(
                Bytes.ConcatBytes(Bytes.Utf8("rotation:"), newRoot));
            var rotationQuorum = FlowQuorum(
                rotationDigest,
                soma.Era,
                k,
                n,
                "flow-rotation",
                "flow-rotation-nonce");
            if (!(rotationQuorum.PositiveOk && rotationQuorum.PhasesBind))
            {
                throw new EraFlowException("rotation quorum refused");
            }

            Push(
                checks,
                "rotation_requires_quorum",
                rotationQuorum.PositiveOk && rotationQuorum.PhasesBind);
            var wrongRootRefused = RaisesRotation(() =>
                GermlineSoma.ApplyRotation(
                    soma,
                    approval,
                    GermlineSoma.CreateSomaRoot(),
                    germline.Public));
            var wrongGermline = GermlineSoma.CreateGermline();
            var wrongGermlineRefused = RaisesRotation(() =>
                GermlineSoma.ApplyRotation(soma, approval, newRoot, wrongGermline.Public));
            Push(
                checks,
                "rotation_approved_by_germline",
                wrongRootRefused && wrongGermlineRefused);
            var rotated = GermlineSoma.ApplyRotation(soma, approval, newRoot, germline.Public);
            var rotatedEraKey = rotated.EraKey(rotated.Era);
            var rotatedRoot = rotated.Root;
            var rotatedLifeKey = BubbleLife.KeyAt(rotatedRoot, rotated.Era);
            Push(
                checks,
                "rotation_advances_lineage",
                rotated.Generation == soma.Generation + 1 &&
                rotated.Era == soma.Era + 1 &&
                !string.Equals(rotated.Commitment(), soma.Commitment(), StringComparison.Ordinal) &&
                Bytes.ConstantTimeEqual(rotatedEraKey, rotatedLifeKey));

            var rotatedSplit = EraCustody.SplitRoot(rotatedRoot, k, n);
            rotatedVaultDir = new TempVault("bubble-era-flow-rotated-vault-");
            var rotatedVaultStore = rotatedVaultDir.Path;
            var rotatedTopology = BuildTopology(parsed, rotatedSplit);
            var rotatedProfileReport = ProductionProfileValidator.Validate(parsed, rotatedTopology);
            Push(checks, "production_profile_ready_after_rotation", rotatedProfileReport.Ok);
            var rotatedEntries = FlowCustodians(rotatedSplit.Commitments);
            var rotatedSurfacing = FlowSurface(rotatedEntries, rotated.Era);
            var rotatedPayload = Bytes.ConcatBytes(payload, Bytes.Utf8("|rotated"));
            var rotatedKeyShards = rotatedSplit.Shards.Take(ki).ToArray();
            var rotatedBlob = EraVault.SealWithShares(
                rotatedPayload,
                rotatedVaultStore,
                rotatedKeyShards,
                rotatedSplit.Metadata,
                rotated.Era,
                habitat);
            var rotatedOpen = EraVault.OpenWithShares(
                rotatedBlob,
                rotatedVaultStore,
                rotatedKeyShards,
                rotatedSplit.Metadata,
                rotated.Era,
                habitat);
            Push(
                checks,
                "rotated_split_and_seal_round_trip",
                rotatedSurfacing.Ok &&
                Bytes.ConstantTimeEqual(rotatedOpen, rotatedPayload) &&
                !string.Equals(
                    rotatedSplit.RootCommitment,
                    split.RootCommitment,
                    StringComparison.Ordinal));
            var oldOpensNew = RaisesLifeOrVault(() =>
                EraVault.OpenWithShares(
                    rotatedBlob,
                    rotatedVaultStore,
                    keyShards,
                    metadata,
                    rotated.Era,
                    habitat));
            var newOpensOld = RaisesLifeOrVault(() =>
                EraVault.OpenWithShares(
                    sealedBlob,
                    vaultStore,
                    rotatedKeyShards,
                    rotatedSplit.Metadata,
                    era,
                    habitat));
            var oldOpensOld = Bytes.ConstantTimeEqual(
                EraVault.OpenWithShares(
                    sealedBlob,
                    vaultStore,
                    keyShards,
                    metadata,
                    era,
                    habitat),
                payload);
            Push(
                checks,
                "old_and_new_roots_are_domain_separated",
                oldOpensNew && newOpensOld);
            Push(checks, "old_ciphertext_old_root_limit", oldOpensOld);

            var rotatedQuorum = FlowQuorum(
                EraKdf.Sha256Hex(rotatedPayload),
                rotated.Era,
                k,
                n,
                "flow-action-rotated",
                "flow-action-rotated-nonce");
            Push(checks, "rotated_era_quorum_ok", rotatedQuorum.PositiveOk);

            var vaultKey = EraVault.VaultKeyFromShares(
                rotatedKeyShards,
                rotatedSplit.Metadata,
                habitat);
            var record = CanonValue.Object(
                ("format", CanonValue.String(EraVerify.Format)),
                ("era", CanonValue.Int(rotated.Era)),
                ("epoch", CanonValue.Int(rotated.Era)),
                ("habitat", CanonValue.String(Bytes.BytesToHex(habitat))),
                ("blob", CanonValue.String(Bytes.Base64Encode(rotatedBlob))),
                ("plaintext_sha256", CanonValue.String(EraKdf.Sha256Hex(rotatedPayload))));
            VerifyResult before;
            VerifyResult after;
            long[] destroyed;
            try
            {
                before = EraVerify.VerifySeal(
                    record,
                    rotatedVaultStore,
                    vaultKey,
                    EraVault.VaultWindow);
                destroyed = EraVerify.ShredEra(
                    rotatedVaultStore,
                    rotated.Era,
                    vaultKey,
                    EraVault.VaultWindow);
                after = EraVerify.VerifySeal(
                    record,
                    rotatedVaultStore,
                    vaultKey,
                    EraVault.VaultWindow);
            }
            catch (EraVerifyException ex)
            {
                throw new EraFlowException(ex.Message);
            }

            Push(
                checks,
                "era_store_shred_refuses_open",
                string.Equals(before.Status, "OPENED", StringComparison.Ordinal) &&
                destroyed.Contains(rotated.Era) &&
                string.Equals(after.Status, "REFUSED", StringComparison.Ordinal) &&
                after.Reason.Contains("destroyed", StringComparison.OrdinalIgnoreCase));
            var afterShredRefused = RaisesLifeOrVault(() =>
                EraVault.OpenWithShares(
                    rotatedBlob,
                    rotatedVaultStore,
                    rotatedKeyShards,
                    rotatedSplit.Metadata,
                    rotated.Era,
                    habitat));
            Push(
                checks,
                "shred_removes_store_copy_and_shares_cannot_rederive",
                afterShredRefused);

            if (terminalCustodian is not null)
            {
                try
                {
                    terminalDir = new TempVault("bubble-era-flow-terminal-vault-");
                    var terminalPath = terminalDir.Path;
                    var terminalVault = new TerminalEraVault(
                        terminalPath,
                        terminalCustodian,
                        EraVault.VaultWindow);
                    var terminalBlob = terminalVault.Seal(rotatedPayload, rotated.Era, habitat);
                    var terminalOpened = terminalVault.Open(terminalBlob, rotated.Era, habitat);
                    Push(
                        checks,
                        "terminal_era_custodian_round_trip",
                        Bytes.ConstantTimeEqual(terminalOpened, rotatedPayload));
                    var indexPath = Path.Combine(terminalPath, EpochStore.EpochIndexName);
                    var indexBackup = File.ReadAllBytes(indexPath);
                    var destroyedTerminal = terminalVault.Destroy(rotated.Era);
                    var refusedAfterDestroy = RaisesEraVault(() =>
                        terminalVault.Open(terminalBlob, rotated.Era, habitat));
                    var secondDestroy = terminalVault.Destroy(rotated.Era);
                    Push(
                        checks,
                        "terminal_era_destroy_refused",
                        destroyedTerminal && !secondDestroy && refusedAfterDestroy);
                    File.WriteAllBytes(indexPath, indexBackup);
                    var restoredTerminal = new TerminalEraVault(
                        terminalPath,
                        terminalCustodian,
                        EraVault.VaultWindow);
                    var restoredOpenRefused = RaisesEraVault(() =>
                        restoredTerminal.Open(terminalBlob, rotated.Era, habitat));
                    Push(
                        checks,
                        "terminal_era_backup_cannot_resurrect",
                        restoredOpenRefused &&
                        string.Equals(
                            restoredTerminal.Status(rotated.Era),
                            EraDestroy.StatusDestroyed,
                            StringComparison.Ordinal));
                }
                catch (Exception ex) when (ex is EraVaultException or EraDestroyException or IOException or UnauthorizedAccessException)
                {
                    throw new EraFlowException($"terminal era flow refused: {ex.Message}");
                }
            }

            var ok = checks.All(check => check.Ok);
            return new EraFlowReport(
                ok,
                checks,
                soma.Generation,
                rotated.Generation,
                era,
                rotated.Era,
                k,
                n,
                []);
        }
        finally
        {
            vaultDir?.Dispose();
            rotatedVaultDir?.Dispose();
            terminalDir?.Dispose();
        }
    }

    private static Topology BuildTopology(ProductionProfile profile, SplitRootResult split)
    {
        var count = (int)profile.Threshold.N;
        var providers = profile.Providers.Select(provider => provider.Id).ToList();
        var commitments = split.Commitments;
        var shares = new List<ProfileShare>(count);
        for (var index = 0; index < count; index++)
        {
            var commitment = index < commitments.Count ? commitments[index] : string.Empty;
            var salt = EraKdf.Sha256Hex(Bytes.Utf8($"flow-salt-{index}-{commitment}"));
            var nonceDigest = EraKdf.Sha256Hex(Bytes.Utf8($"flow-nonce-{index}-{commitment}"));
            shares.Add(new ProfileShare(
                $"s{index + 1}",
                $"c{index + 1}",
                $"d{index + 1}",
                $"h{index + 1}",
                providers[index % providers.Count],
                $"u{index + 1}",
                new ProfileEnvelope(1, "argon2id", 19, 21, salt, nonceDigest[..24])));
        }

        return new Topology(
            ProductionProfileParser.TopologySchema,
            1,
            [],
            shares);
    }

    private static CanonValue FlowAnchor(string digest) => CanonValue.Object(
        ("anchor_id", CanonValue.String("flow-anchor")),
        ("digest", CanonValue.String(digest)));

    private static SurfacingReport FlowSurface(IReadOnlyList<CustodianEntry> entries, long era)
    {
        try
        {
            var registry = entries.ToDictionary(
                entry => entry.Custodian.CustodianId,
                entry => entry.Custodian,
                StringComparer.Ordinal);
            var monitor = new SurfacingMonitor(registry, true);
            foreach (var entry in entries)
            {
                monitor.Submit(
                    Surfacing.MakeSurfacingRecord(entry.Custodian, entry.KeyPair, era, 1),
                    FlowAnchor);
            }

            return monitor.Evaluate(era);
        }
        catch (SurfacingException ex)
        {
            throw new EraFlowException(ex.Message);
        }
    }

    private static List<CustodianEntry> FlowCustodians(IReadOnlyList<string> commitments)
    {
        var entries = new List<CustodianEntry>(commitments.Count);
        for (var index = 0; index < commitments.Count; index++)
        {
            try
            {
                var (custodian, keypair) = Surfacing.RegisterCustodian(
                    $"c{index + 1}",
                    $"d{index + 1}",
                    commitments[index]);
                entries.Add(new CustodianEntry(custodian, keypair));
            }
            catch (SurfacingException ex)
            {
                throw new EraFlowException(ex.Message);
            }
        }

        return entries;
    }

    private static QuorumOutcome FlowQuorum(
        string actionDigest,
        long era,
        long threshold,
        long count,
        string requestId,
        string nonce)
    {
        try
        {
            var entries = new List<(Approver Approver, HybridKeyPair KeyPair)>();
            var total = (int)count;
            for (var index = 0; index < total; index++)
            {
                var phase = index % 2 == 0 ? "water" : "air";
                var (approver, keypair) = Amphibious.RegisterApprover(
                    $"ap{index + 1}",
                    $"d{index + 1}",
                    phase);
                entries.Add((approver, keypair));
            }

            var registry = entries.ToDictionary(
                entry => entry.Approver.ApproverId,
                entry => entry.Approver,
                StringComparer.Ordinal);
            var request = Amphibious.CreateRequest(requestId, actionDigest, era, nonce);
            var approvals = CanonValue.Array(entries.Select(entry =>
                Amphibious.SignApproval(entry.Approver, entry.KeyPair, request)));
            var positive = Amphibious.EvaluateQuorum(
                request,
                approvals,
                registry,
                new QuorumOptions { Threshold = threshold, MinDomains = threshold });
            var waterEntries = entries
                .Where(entry => string.Equals(entry.Approver.Phase, "water", StringComparison.Ordinal))
                .ToList();
            var waterRegistry = waterEntries.ToDictionary(
                entry => entry.Approver.ApproverId,
                entry => entry.Approver,
                StringComparer.Ordinal);
            var waterApprovals = CanonValue.Array(waterEntries.Select(entry =>
                Amphibious.SignApproval(entry.Approver, entry.KeyPair, request)));
            var negative = Amphibious.EvaluateQuorum(
                request,
                waterApprovals,
                waterRegistry,
                new QuorumOptions { Threshold = 1, MinDomains = 1 });
            var phasesBind = !negative.Ok &&
                negative.Reasons.Any(reason =>
                    string.Equals(reason, "missing_phase:air", StringComparison.Ordinal));
            return new QuorumOutcome(positive.Ok, phasesBind, registry.Count);
        }
        catch (AmphibiousException ex)
        {
            throw new EraFlowException(ex.Message);
        }
    }

    private static void Push(List<EraFlowCheck> checks, string name, bool ok) =>
        checks.Add(new EraFlowCheck(name, ok));

    private static bool RaisesCustodyValidation(Action action)
    {
        try
        {
            action();
        }
        catch (CustodyException ex) when (ex.Kind == CustodyErrorKind.Validation)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }

        return false;
    }

    private static bool RaisesLifeOrVault(Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is LifeException or EraVaultException)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }

        return false;
    }

    private static bool RaisesRotation(Action action)
    {
        try
        {
            action();
        }
        catch (RotationException)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }

        return false;
    }

    private static bool RaisesEraVault(Action action)
    {
        try
        {
            action();
        }
        catch (EraVaultException)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }

        return false;
    }

    private sealed record CustodianEntry(Custodian Custodian, HybridKeyPair KeyPair);

    private sealed record QuorumOutcome(bool PositiveOk, bool PhasesBind, int RegistryLength);

    private sealed class TempVault : IDisposable
    {
        public TempVault(string prefix)
        {
            var random = Bytes.RandomBytes(8);
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                $"{prefix}{Environment.ProcessId}-{Bytes.BytesToHex(random)}");
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    Directory.Delete(Path, recursive: true);
                }
            }
            catch (Exception)
            {
                // Best-effort cleanup.
            }
        }
    }
}
