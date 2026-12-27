using System.Security.Cryptography;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Raised when a rotation plan, state or verification is refused.</summary>
public sealed class RotationError : Exception
{
    /// <summary>Constructs a rotation refusal.</summary>
    public RotationError(string message) : base(message)
    {
    }
}

/// <summary>The owner key plus distinct quorum signers allowed to authorise revocation.</summary>
public sealed class RevocationPolicy
{
    /// <summary>Validates and constructs a revocation policy.</summary>
    public RevocationPolicy(
        HybridPublicKey? ownerPublic,
        IReadOnlyDictionary<string, HybridPublicKey>? quorumPublics,
        long? quorumThreshold)
    {
        if (ownerPublic is null)
        {
            throw new RotationError("revocation owner_public must be a HybridPublicKey");
        }

        if (quorumPublics is null || quorumPublics.Count == 0)
        {
            throw new RotationError("revocation quorum_publics must be a non-empty map");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var copy = new SortedDictionary<string, HybridPublicKey>(StringComparer.Ordinal);
        foreach (var pair in quorumPublics)
        {
            if (!Rotation.IsToken(pair.Key))
            {
                throw new RotationError("revocation quorum signer id is invalid");
            }

            if (pair.Value is null)
            {
                throw new RotationError("revocation quorum public key is invalid");
            }

            var represented = $"{Bytes.BytesToHex(pair.Value.Classical)}:{Bytes.BytesToHex(pair.Value.Pqc)}";
            if (!seen.Add(represented))
            {
                throw new RotationError("revocation quorum public keys must be distinct");
            }

            copy[pair.Key] = pair.Value;
        }

        if (quorumThreshold is null ||
            quorumThreshold < 1 ||
            quorumThreshold > copy.Count)
        {
            throw new RotationError("revocation quorum threshold is invalid");
        }

        OwnerPublic = ownerPublic;
        QuorumPublics = copy;
        QuorumThreshold = quorumThreshold.Value;
    }

    /// <summary>Owner hybrid public key.</summary>
    public HybridPublicKey OwnerPublic { get; }

    /// <summary>Distinct quorum public keys keyed by signer id.</summary>
    public IReadOnlyDictionary<string, HybridPublicKey> QuorumPublics { get; }

    /// <summary>Minimum quorum signers required.</summary>
    public long QuorumThreshold { get; }
}

/// <summary>Options for <see cref="Rotation.PlanRotation"/>.</summary>
public sealed class RotationPlanOptions
{
    /// <summary>Approval reason.</summary>
    public string Reason { get; set; } = string.Empty;

    /// <summary><c>routine</c> (default when null or empty) or <c>revocation</c>.</summary>
    public string? Mode { get; set; }
}

/// <summary>A rotation plan binding an old soma to a new root with a germline approval.</summary>
public sealed class RotationPlan
{
    private readonly byte[] _newRoot;

    /// <summary>Constructs a plan from explicit parts (normal callers use <see cref="Rotation.PlanRotation"/>).</summary>
    public RotationPlan(
        SomaState? oldSoma,
        byte[]? newRoot,
        CanonValue? approval,
        string? mode,
        string? actionDigest)
    {
        if (oldSoma is null)
        {
            throw new RotationError("old_soma must be a SomaState");
        }

        if (newRoot is null)
        {
            throw new RotationError("new_root must be exactly 32 bytes");
        }

        OldSoma = oldSoma;
        _newRoot = (byte[])newRoot.Clone();
        Approval = approval;
        Mode = mode ?? string.Empty;
        ActionDigest = actionDigest ?? string.Empty;
    }

    /// <summary>Returns the signed germline approval.</summary>
    public CanonValue? Approval { get; }

    /// <summary>Old soma state.</summary>
    public SomaState OldSoma { get; }

    /// <summary>Rotation mode (<c>routine</c> or <c>revocation</c>).</summary>
    public string Mode { get; }

    /// <summary>Action digest of the germline approval payload.</summary>
    public string ActionDigest { get; }

    /// <summary>Returns a copy of the new root.</summary>
    public byte[] NewRoot => (byte[])_newRoot.Clone();

    /// <summary>Returns the old soma commitment.</summary>
    public string OldCommitment => OldSoma.Commitment();

    /// <summary>Returns the commitment of the new root.</summary>
    public string NewCommitment => EraKdf.Sha256Hex(_newRoot);

    /// <summary>Redacted representation; never exposes root material.</summary>
    public override string ToString() =>
        $"RotationPlan(mode={GoJsonString(Mode)}, old_era={OldSoma.Era}, new_root=<redacted>)";

    private static string GoJsonString(string text)
    {
        var output = new StringBuilder(text.Length + 2);
        output.Append('"');
        foreach (var ch in text)
        {
            switch (ch)
            {
                case '"':
                    output.Append("\\\"");
                    break;
                case '\\':
                    output.Append("\\\\");
                    break;
                case '\n':
                    output.Append("\\n");
                    break;
                case '\r':
                    output.Append("\\r");
                    break;
                case '\t':
                    output.Append("\\t");
                    break;
                case '\u2028':
                    output.Append("\\u2028");
                    break;
                case '\u2029':
                    output.Append("\\u2029");
                    break;
                default:
                    if (ch < 0x20)
                    {
                        output.Append($"\\u{(int)ch:x4}");
                    }
                    else
                    {
                        output.Append(ch);
                    }

                    break;
            }
        }

        output.Append('"');
        return output.ToString();
    }
}

/// <summary>Input item for <see cref="RotationManager.ResealBatch"/>.</summary>
public sealed class ResealItem
{
    /// <summary>Ciphertext sealed under the old era.</summary>
    public byte[] OldBlob { get; set; } = [];

    /// <summary>Bound habitat bytes.</summary>
    public byte[] Habitat { get; set; } = [];
}

/// <summary>Options for <see cref="RotationManager.Finalize"/>.</summary>
public sealed class FinalizeOptions
{
    /// <summary>Veto statements (only verified, never trusted as booleans).</summary>
    public IReadOnlyList<CanonValue> Vetoes { get; set; } = [];

    /// <summary>Signed owner authorization for revocation plans.</summary>
    public CanonValue? OwnerAuthorization { get; set; }

    /// <summary>Signed quorum authorization sequence for revocation plans.</summary>
    public CanonValue? QuorumAuthorizations { get; set; }

    /// <summary>Caller boolean; refused for revocation plans.</summary>
    public bool OwnerApproval { get; set; }

    /// <summary>Caller boolean; refused for revocation plans.</summary>
    public bool RevocationQuorum { get; set; }
}

/// <summary>Options for <see cref="RotationManager"/>.</summary>
public sealed class RotationManagerOptions
{
    /// <summary>Old era root shares.</summary>
    public IReadOnlyList<byte[]> OldShards { get; set; } = [];

    /// <summary>Old era custody metadata.</summary>
    public CustodyMetadata? OldMetadata { get; set; }

    /// <summary>New era root shares.</summary>
    public IReadOnlyList<byte[]> NewShards { get; set; } = [];

    /// <summary>New era custody metadata.</summary>
    public CustodyMetadata? NewMetadata { get; set; }

    /// <summary>Germline public key that verifies rotation approvals and vetoes.</summary>
    public HybridPublicKey? GermlinePublic { get; set; }

    /// <summary>Optional revocation policy.</summary>
    public RevocationPolicy? RevocationPolicy { get; set; }

    /// <summary>Rotation state file path.</summary>
    public string StatePath { get; set; } = string.Empty;

    /// <summary>Optional new vault store path; defaults to <c>&lt;state&gt;.vault</c>.</summary>
    public string? NewVaultPath { get; set; }
}

/// <summary>Static helpers for the resumable rotation re-seal overlay.</summary>
public static class Rotation
{
    /// <summary>Persisted rotation state schema.</summary>
    public const string StateSchema = "bubble-production-rotation-state-v1";

    /// <summary>Revocation authorization payload schema.</summary>
    public const string RevocationSchema = "bubble-production-revocation-v1";

    /// <summary>Owner authorization payload type.</summary>
    public const string RevocationOwnerType = "revocation-owner";

    /// <summary>Quorum authorization payload type.</summary>
    public const string RevocationQuorumType = "revocation-quorum";

    private static readonly byte[] ExpectedPrefix = Bytes.Utf8("bubble-production-rotation-expected-v1|");

    private static readonly HashSet<string> RevocationPayloadKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "action_digest",
        "old_commitment",
        "new_commitment",
        "mode",
        "reason",
        "signer_id",
    };

    /// <summary>Parses a <c>{version, k, n, commitments, root_commitment}</c> metadata object.</summary>
    public static CustodyMetadata MetadataFromValue(CanonValue? value)
    {
        if (value is null || value.Kind != CanonKind.Object)
        {
            throw new RotationError("rotation shards do not match the plan");
        }

        try
        {
            return EraCustody.ValidateMetadataObject(value);
        }
        catch (Exception)
        {
            throw new RotationError("rotation shards do not match the plan");
        }
    }

    /// <summary>Creates a rotation plan and germline approval.</summary>
    public static RotationPlan PlanRotation(
        SomaState? oldSoma,
        byte[]? newRoot,
        GermlineAuthority? germline,
        RotationPlanOptions? options)
    {
        if (oldSoma is null)
        {
            throw new RotationError("old_soma must be a SomaState");
        }

        if (newRoot is null || newRoot.Length != 32)
        {
            throw new RotationError("new_root must be exactly 32 bytes");
        }

        if (germline is null)
        {
            throw new RotationError("germline must be a GermlineAuthority");
        }

        var mode = string.IsNullOrEmpty(options?.Mode) ? "routine" : options!.Mode!;
        if (!string.Equals(mode, "routine", StringComparison.Ordinal) &&
            !string.Equals(mode, "revocation", StringComparison.Ordinal))
        {
            throw new RotationError("mode must be routine or revocation");
        }

        CanonValue approval;
        try
        {
            approval = GermlineSoma.ApproveRotation(germline, oldSoma, newRoot, options?.Reason);
        }
        catch (GermlineSomaException ex)
        {
            throw new RotationError(ex.Message);
        }

        string digest;
        try
        {
            digest = GermlineSoma.ApprovalDigest(approval);
        }
        catch (GermlineSomaException ex)
        {
            throw new RotationError(ex.Message);
        }

        return new RotationPlan(oldSoma, newRoot, approval, mode, digest);
    }

    /// <summary>Signs a revocation owner authorization.</summary>
    public static CanonValue SignOwnerAuthorization(
        HybridKeyPair? ownerKeypair,
        RotationPlan? plan,
        string reason)
    {
        if (ownerKeypair is null)
        {
            throw new RotationError("owner signer must be a HybridKeyPair");
        }

        var payload = RevocationPayload(plan, RevocationOwnerType, reason, null);
        try
        {
            return ProductionCommon.SignPayload(ownerKeypair, payload, era: 0);
        }
        catch (CryptoException ex)
        {
            throw new RotationError(ex.Message);
        }
    }

    /// <summary>Signs a revocation quorum authorization.</summary>
    public static CanonValue SignQuorumAuthorization(
        HybridKeyPair? quorumKeypair,
        RotationPlan? plan,
        string signerId,
        string reason)
    {
        if (quorumKeypair is null)
        {
            throw new RotationError("quorum signer must be a HybridKeyPair");
        }

        var payload = RevocationPayload(plan, RevocationQuorumType, reason, signerId);
        try
        {
            return ProductionCommon.SignPayload(quorumKeypair, payload, era: 0);
        }
        catch (CryptoException ex)
        {
            throw new RotationError(ex.Message);
        }
    }

    internal static CanonValue RevocationPayload(
        RotationPlan? plan,
        string statementType,
        string reason,
        string? signerId)
    {
        if (plan is null)
        {
            throw new RotationError("plan must be a RotationPlan");
        }

        if (!string.Equals(plan.Mode, "revocation", StringComparison.Ordinal))
        {
            throw new RotationError("revocation authorization requires a revocation plan");
        }

        RequireBoundedText(reason, "reason");
        var fields = new List<(string Key, CanonValue Value)>
        {
            ("schema", CanonValue.String(RevocationSchema)),
            ("type", CanonValue.String(statementType)),
            ("action_digest", CanonValue.String(plan.ActionDigest)),
            ("old_commitment", CanonValue.String(plan.OldCommitment)),
            ("new_commitment", CanonValue.String(plan.NewCommitment)),
            ("mode", CanonValue.String("revocation")),
            ("reason", CanonValue.String(reason)),
        };
        if (signerId is not null)
        {
            if (!IsToken(signerId))
            {
                throw new RotationError("revocation signer_id is invalid");
            }

            fields.Add(("signer_id", CanonValue.String(signerId)));
        }

        return CanonValue.Object(fields.ToArray());
    }

    internal static bool VerifyRevocationStatement(
        CanonValue? statement,
        HybridPublicKey? publicKey,
        RotationPlan plan,
        string statementType,
        string? signerId)
    {
        if (statement is null || statement.Kind != CanonKind.Object)
        {
            return false;
        }

        if (!ProductionCommon.VerifySignedStatement(statement, publicKey, expectedEra: 0))
        {
            return false;
        }

        if (!statement.ObjectValue.TryGetValue("payload", out var payload) ||
            payload.Kind != CanonKind.Object)
        {
            return false;
        }

        var fields = payload.ObjectValue;
        var expected = 7 + (signerId is null ? 0 : 1);
        if (fields.Count != expected || !fields.Keys.All(RevocationPayloadKeys.Contains))
        {
            return false;
        }

        if (signerId is not null && !fields.ContainsKey("signer_id"))
        {
            return false;
        }

        return string.Equals(StringField(payload, "schema"), RevocationSchema, StringComparison.Ordinal) &&
               string.Equals(StringField(payload, "type"), statementType, StringComparison.Ordinal) &&
               string.Equals(StringField(payload, "action_digest"), plan.ActionDigest, StringComparison.Ordinal) &&
               string.Equals(StringField(payload, "old_commitment"), plan.OldCommitment, StringComparison.Ordinal) &&
               string.Equals(StringField(payload, "new_commitment"), plan.NewCommitment, StringComparison.Ordinal) &&
               string.Equals(StringField(payload, "mode"), "revocation", StringComparison.Ordinal) &&
               (signerId is null ||
                string.Equals(StringField(payload, "signer_id"), signerId, StringComparison.Ordinal));
    }

    internal static void RequireBoundedText(string? value, string name)
    {
        if (string.IsNullOrEmpty(value) ||
            ProductionValues.CodePointCount(value) > 256 ||
            value.Any(ch => ch < 0x20))
        {
            throw new RotationError($"{name} must be bounded non-empty text");
        }
    }

    internal static string StringField(CanonValue obj, string key) =>
        obj.Kind == CanonKind.Object &&
        obj.ObjectValue.TryGetValue(key, out var value) &&
        value.Kind == CanonKind.String
            ? value.StringValue
            : string.Empty;

    internal static bool IsToken(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        if (!IsAsciiAlphanumeric(value[0]))
        {
            return false;
        }

        for (var i = 1; i < value.Length; i++)
        {
            var c = value[i];
            if (!IsAsciiAlphanumeric(c) && c != '.' && c != '_' && c != ':' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsHexValue(string? value)
    {
        if (value is null || value.Length % 2 != 0)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    internal static string ExpectedMac(IReadOnlyList<byte[]> newShards, string planId, IReadOnlyList<string> expectedItems, IReadOnlyDictionary<string, RotationItem> items)
    {
        var joined = new List<byte>(ExpectedPrefix);
        for (var i = 0; i < newShards.Count; i++)
        {
            if (i > 0)
            {
                joined.Add((byte)'|');
            }

            joined.AddRange(newShards[i]);
        }

        var key = SHA256.HashData(joined.ToArray());
        var sortedExpected = expectedItems.OrderBy(item => item, StringComparer.Ordinal).ToArray();
        // The expected-item MAC covers the compact canonical JSON form (no
        // spaces after separators), matching the Python reference vectors.
        var payload = new StringBuilder();
        payload.Append("{\"expected_items\":[");
        for (var i = 0; i < sortedExpected.Length; i++)
        {
            if (i > 0)
            {
                payload.Append(',');
            }

            payload.Append(CompactJsonString(sortedExpected[i]));
        }

        payload.Append("],\"items\":{");
        var first = true;
        foreach (var pair in items.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            if (!first)
            {
                payload.Append(',');
            }

            first = false;
            payload.Append(CompactJsonString(pair.Key));
            payload.Append(":{\"habitat\":");
            payload.Append(CompactJsonString(pair.Value.Habitat));
            payload.Append(",\"new_blob\":");
            payload.Append(CompactJsonString(pair.Value.NewBlob));
            payload.Append(",\"old_blob\":");
            payload.Append(CompactJsonString(pair.Value.OldBlob));
            payload.Append('}');
        }

        payload.Append("},\"plan_id\":");
        payload.Append(CompactJsonString(planId));
        payload.Append('}');
        using var mac = new HMACSHA256(key);
        return Bytes.BytesToHex(mac.ComputeHash(Bytes.Utf8(payload.ToString())));
    }

    private static string CompactJsonString(string text)
    {
        var output = new StringBuilder(text.Length + 2);
        output.Append('"');
        foreach (var ch in text)
        {
            switch (ch)
            {
                case '"':
                    output.Append("\\\"");
                    break;
                case '\\':
                    output.Append("\\\\");
                    break;
                case '\b':
                    output.Append("\\b");
                    break;
                case '\f':
                    output.Append("\\f");
                    break;
                case '\n':
                    output.Append("\\n");
                    break;
                case '\r':
                    output.Append("\\r");
                    break;
                case '\t':
                    output.Append("\\t");
                    break;
                default:
                    if (ch < 0x20)
                    {
                        output.Append($"\\u{(int)ch:x4}");
                    }
                    else
                    {
                        output.Append(ch);
                    }

                    break;
            }
        }

        output.Append('"');
        return output.ToString();
    }

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/// <summary>Persisted rotation item (hex-encoded ciphertexts and habitat).</summary>
internal sealed class RotationItem
{
    public RotationItem(string oldBlob, string newBlob, string habitat)
    {
        OldBlob = oldBlob;
        NewBlob = newBlob;
        Habitat = habitat;
    }

    public string OldBlob { get; }

    public string NewBlob { get; }

    public string Habitat { get; }
}

/// <summary>
/// Performs resumable per-item re-seal with mandatory verification before
/// retirement. Persisted state holds plans, commitments and ciphertexts, never
/// root material. Old shares are retired logically, not physically destroyed.
/// </summary>
public sealed class RotationManager
{
    private static readonly HashSet<string> StateKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "plan_id",
        "old_commitment",
        "new_commitment",
        "items",
        "expected_items",
        "expected_mac",
        "finalized",
        "retired",
    };

    private static readonly HashSet<string> ItemKeys = new(StringComparer.Ordinal)
    {
        "old_blob",
        "new_blob",
        "habitat",
    };

    private readonly object _gate = new();
    private readonly RotationPlan _plan;
    private readonly IReadOnlyList<byte[]> _oldShards;
    private readonly CustodyMetadata _oldMetadata;
    private readonly IReadOnlyList<byte[]> _newShards;
    private readonly CustodyMetadata _newMetadata;
    private readonly HybridPublicKey _germlinePublic;
    private readonly RevocationPolicy? _revocationPolicy;
    private readonly string _statePath;
    private readonly string _newVaultPath;
    private RotationState _state;
    private bool _stateMacOk = true;
    private bool _finalizeChecked;

    /// <summary>Validates shards against the plan and loads persisted state.</summary>
    public RotationManager(RotationPlan? plan, RotationManagerOptions? options)
    {
        if (plan is null)
        {
            throw new RotationError("plan must be a RotationPlan");
        }

        if (options is null)
        {
            throw new RotationError("germline_public is required");
        }

        if (options.GermlinePublic is null)
        {
            throw new RotationError("germline_public is required");
        }

        if (options.OldShards is null ||
            options.OldMetadata is null ||
            options.NewShards is null ||
            options.NewMetadata is null)
        {
            throw new RotationError("rotation shards do not match the plan");
        }

        byte[] oldRoot;
        try
        {
            oldRoot = EraCustody.ReconstructRoot(options.OldShards, options.OldMetadata);
        }
        catch (Exception)
        {
            throw new RotationError("rotation shards do not match the plan");
        }

        if (!string.Equals(EraKdf.Sha256Hex(oldRoot), plan.OldCommitment, StringComparison.Ordinal))
        {
            throw new RotationError("rotation old shards do not match the plan");
        }

        byte[] newRoot;
        try
        {
            newRoot = EraCustody.ReconstructRoot(options.NewShards, options.NewMetadata);
        }
        catch (Exception)
        {
            throw new RotationError("rotation shards do not match the plan");
        }

        if (!string.Equals(EraKdf.Sha256Hex(newRoot), plan.NewCommitment, StringComparison.Ordinal))
        {
            throw new RotationError("rotation new shards do not match the approved root");
        }

        if (string.IsNullOrEmpty(options.StatePath))
        {
            throw new RotationError("rotation state is unreadable");
        }

        _plan = plan;
        _oldShards = options.OldShards.Select(shard => (byte[])shard.Clone()).ToArray();
        _oldMetadata = options.OldMetadata;
        _newShards = options.NewShards.Select(shard => (byte[])shard.Clone()).ToArray();
        _newMetadata = options.NewMetadata;
        _germlinePublic = options.GermlinePublic;
        _revocationPolicy = options.RevocationPolicy;
        _statePath = Path.GetFullPath(options.StatePath);
        _newVaultPath = string.IsNullOrEmpty(options.NewVaultPath)
            ? _statePath + ".vault"
            : Path.GetFullPath(options.NewVaultPath!);
        _state = InitialState();
        var (loaded, macOk) = Load();
        _state = loaded;
        _stateMacOk = macOk;
    }

    /// <summary>Returns the absolute state file path.</summary>
    public string StatePath => _statePath;

    /// <summary>Returns the absolute new vault store path.</summary>
    public string NewVaultPath => _newVaultPath;

    /// <summary>Returns the rotation plan.</summary>
    public RotationPlan Plan => _plan;

    /// <summary>Redacted representation; never exposes root material.</summary>
    public override string ToString() => "RotationManager(<roots hidden>)";

    /// <summary>Re-seals up to <paramref name="batchSize"/> new items and returns their ids.</summary>
    public IReadOnlyList<string> ResealBatch(
        IReadOnlyDictionary<string, ResealItem>? data,
        long batchSize = 1)
    {
        if (data is null)
        {
            throw new RotationError("data must be a mapping");
        }

        if (batchSize < 1)
        {
            throw new RotationError("batch_size must be a positive int");
        }

        lock (_gate)
        {
            if (_state.Finalized)
            {
                throw new RotationError("rotation is already finalized");
            }

            if (_state.Retired)
            {
                throw new RotationError("rotation is already retired");
            }

            if (!_stateMacOk)
            {
                throw new RotationError("rotation expected item set is unauthenticated");
            }

            var expectedItems = data.Keys.OrderBy(key => key, StringComparer.Ordinal).ToList();
            var merged = _state.ExpectedItems
                .Concat(expectedItems)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(item => item, StringComparer.Ordinal)
                .ToList();
            if (!merged.SequenceEqual(_state.ExpectedItems, StringComparer.Ordinal))
            {
                _state.ExpectedItems = merged;
                Save(_state);
            }

            var done = new List<string>();
            foreach (var itemId in expectedItems)
            {
                if (done.Count >= batchSize)
                {
                    break;
                }

                var input = data[itemId];
                if (input is null)
                {
                    throw new RotationError("rotation item is malformed");
                }

                if (_state.Items.TryGetValue(itemId, out var existing))
                {
                    var oldHex = Bytes.BytesToHex(input.OldBlob ?? []);
                    var habitatHex = Bytes.BytesToHex(input.Habitat ?? []);
                    if (!string.Equals(existing.OldBlob, oldHex, StringComparison.Ordinal) ||
                        !string.Equals(existing.Habitat, habitatHex, StringComparison.Ordinal))
                    {
                        throw new RotationError("rotation existing item does not match supplied data");
                    }

                    continue;
                }

                byte[] plaintext;
                try
                {
                    plaintext = EraCustody.WithCustody(
                        _oldShards,
                        _oldMetadata,
                        custody => custody.Open(input.OldBlob ?? [], _plan.OldSoma.Era, input.Habitat ?? []));
                }
                catch (Exception)
                {
                    throw new RotationError("rotation re-seal failed");
                }

                byte[] newBlob;
                try
                {
                    newBlob = EraVault.SealWithShares(
                        plaintext,
                        _newVaultPath,
                        _newShards,
                        _newMetadata,
                        _plan.OldSoma.Era + 1,
                        input.Habitat ?? []);
                }
                catch (Exception)
                {
                    throw new RotationError("rotation re-seal failed");
                }

                _state.Items[itemId] = new RotationItem(
                    Bytes.BytesToHex(input.OldBlob ?? []),
                    Bytes.BytesToHex(newBlob),
                    Bytes.BytesToHex(input.Habitat ?? []));
                Save(_state);
                done.Add(itemId);
            }

            return done;
        }
    }

    /// <summary>Opens every re-sealed item with both old and new shards.</summary>
    public CanonValue VerifyReseal()
    {
        lock (_gate)
        {
            if (!_stateMacOk)
            {
                throw new RotationError("rotation expected item set is unauthenticated");
            }

            var verified = VerifyResealState(_state);
            return CanonValue.Object(("verified", CanonValue.Int(verified)));
        }
    }

    /// <summary>Verifies the re-sealed items and applies the germline rotation.</summary>
    public SomaState Finalize(FinalizeOptions? options = null)
    {
        options ??= new FinalizeOptions();
        lock (_gate)
        {
            if (_state.Finalized)
            {
                if (!_stateMacOk)
                {
                    throw new RotationError("rotation expected item set is unauthenticated");
                }

                CheckVetoes(options);
                _ = VerifyResealState(_state);
                var newSoma = ApplyRotationLocked();
                _finalizeChecked = true;
                return newSoma;
            }

            if (_state.Retired)
            {
                throw new RotationError("rotation is already retired");
            }

            if (_state.Items.Count == 0)
            {
                throw new RotationError("rotation has no re-sealed items");
            }

            CheckVetoes(options);
            if (!_stateMacOk)
            {
                throw new RotationError("rotation expected item set is unauthenticated");
            }

            _ = VerifyResealState(_state);
            var rotated = ApplyRotationLocked();
            _state.Finalized = true;
            Save(_state);
            _finalizeChecked = true;
            return rotated;
        }
    }

    /// <summary>Logically retires the old root after finalize verification.</summary>
    public CanonValue RetireOldRoot()
    {
        lock (_gate)
        {
            if (!_state.Finalized || !_finalizeChecked)
            {
                throw new RotationError("old root cannot be retired before finalize verification");
            }

            if (!_stateMacOk)
            {
                throw new RotationError("rotation expected item set is unauthenticated");
            }

            _ = VerifyResealState(_state);
            _state.Retired = true;
            Save(_state);
            return CanonValue.Object(
                ("retired", CanonValue.Bool(true)),
                ("old_shards_destroyed", CanonValue.Bool(false)),
                ("old_commitment", CanonValue.String(_plan.OldCommitment)));
        }
    }

    private RotationState InitialState() => new()
    {
        PlanId = _plan.ActionDigest,
        OldCommitment = _plan.OldCommitment,
        NewCommitment = _plan.NewCommitment,
    };

    private (RotationState State, bool MacOk) Load()
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(_statePath);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (InitialState(), true);
        }
        catch (Exception)
        {
            throw new RotationError("rotation state is unreadable");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new RotationError("rotation state is unreadable");
        }

        CanonValue record;
        try
        {
            record = Canon.Loads(text);
        }
        catch (CanonException)
        {
            throw new RotationError("rotation state is unreadable");
        }

        var fields = record.ObjectValue;
        if (fields.Count != StateKeys.Count || !fields.Keys.All(StateKeys.Contains))
        {
            throw new RotationError("rotation state is malformed or for another plan");
        }

        var schema = Rotation.StringField(record, "schema");
        var planId = Rotation.StringField(record, "plan_id");
        var oldCommitment = Rotation.StringField(record, "old_commitment");
        var newCommitment = Rotation.StringField(record, "new_commitment");
        if (!fields.TryGetValue("items", out var itemsRaw) || itemsRaw.Kind != CanonKind.Object ||
            !fields.TryGetValue("expected_items", out var expectedRaw) || expectedRaw.Kind != CanonKind.Array ||
            !fields.TryGetValue("expected_mac", out var macRaw) || macRaw.Kind != CanonKind.String ||
            !fields.TryGetValue("finalized", out var finalizedRaw) || finalizedRaw.Kind != CanonKind.Bool ||
            !fields.TryGetValue("retired", out var retiredRaw) || retiredRaw.Kind != CanonKind.Bool)
        {
            throw new RotationError("rotation state is malformed or for another plan");
        }

        if (!string.Equals(schema, Rotation.StateSchema, StringComparison.Ordinal) ||
            !string.Equals(planId, _plan.ActionDigest, StringComparison.Ordinal) ||
            !string.Equals(oldCommitment, _plan.OldCommitment, StringComparison.Ordinal) ||
            !string.Equals(newCommitment, _plan.NewCommitment, StringComparison.Ordinal))
        {
            throw new RotationError("rotation state is malformed or for another plan");
        }

        var expectedItems = new List<string>();
        var seenExpected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawItem in expectedRaw.ArrayValue)
        {
            if (rawItem.Kind != CanonKind.String || !seenExpected.Add(rawItem.StringValue))
            {
                throw new RotationError("rotation state is malformed or for another plan");
            }

            expectedItems.Add(rawItem.StringValue);
        }

        var items = new SortedDictionary<string, RotationItem>(StringComparer.Ordinal);
        foreach (var pair in itemsRaw.ObjectValue)
        {
            if (pair.Value.Kind != CanonKind.Object)
            {
                throw new RotationError("rotation state item is malformed");
            }

            var entry = pair.Value.ObjectValue;
            if (entry.Count != ItemKeys.Count || !entry.Keys.All(ItemKeys.Contains))
            {
                throw new RotationError("rotation state item is malformed");
            }

            var oldBlob = Rotation.StringField(pair.Value, "old_blob");
            var newBlob = Rotation.StringField(pair.Value, "new_blob");
            var habitat = Rotation.StringField(pair.Value, "habitat");
            if (!Rotation.IsHexValue(oldBlob) ||
                !Rotation.IsHexValue(newBlob) ||
                !Rotation.IsHexValue(habitat) ||
                !entry.ContainsKey("old_blob") ||
                !entry.ContainsKey("new_blob") ||
                !entry.ContainsKey("habitat"))
            {
                throw new RotationError("rotation state item is malformed");
            }

            items[pair.Key] = new RotationItem(oldBlob, newBlob, habitat);
        }

        var computed = ComputeExpectedMac(expectedItems, items);
        var expectedMac = macRaw.StringValue;
        var state = new RotationState
        {
            PlanId = planId,
            OldCommitment = oldCommitment,
            NewCommitment = newCommitment,
            Items = items,
            ExpectedItems = expectedItems,
            ExpectedMac = expectedMac,
            Finalized = finalizedRaw.BoolValue,
            Retired = retiredRaw.BoolValue,
        };
        return (state, string.Equals(expectedMac, computed, StringComparison.Ordinal));
    }

    private string ComputeExpectedMac(IReadOnlyList<string> expectedItems, IReadOnlyDictionary<string, RotationItem> items) =>
        Rotation.ExpectedMac(_newShards, _plan.ActionDigest, expectedItems, items);

    private void Save(RotationState state)
    {
        state.ExpectedMac = ComputeExpectedMac(state.ExpectedItems, state.Items);
        _stateMacOk = true;
        var dir = Path.GetDirectoryName(_statePath) ?? ".";
        var temp = $"{_statePath}.{Bytes.BytesToHex(Bytes.RandomBytes(16))}.tmp";
        var stateValue = CanonValue.Object(
            ("schema", CanonValue.String(Rotation.StateSchema)),
            ("plan_id", CanonValue.String(state.PlanId)),
            ("old_commitment", CanonValue.String(state.OldCommitment)),
            ("new_commitment", CanonValue.String(state.NewCommitment)),
            ("items", CanonValue.Object(state.Items
                .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                .Select(pair => new KeyValuePair<string, CanonValue>(
                    pair.Key,
                    CanonValue.Object(
                        ("habitat", CanonValue.String(pair.Value.Habitat)),
                        ("new_blob", CanonValue.String(pair.Value.NewBlob)),
                        ("old_blob", CanonValue.String(pair.Value.OldBlob))))))),
            ("expected_items", CanonValue.Array(state.ExpectedItems.Select(item => CanonValue.String(item)))),
            ("expected_mac", CanonValue.String(state.ExpectedMac)),
            ("finalized", CanonValue.Bool(state.Finalized)),
            ("retired", CanonValue.Bool(state.Retired)));
        var data = Canon.Dumps(stateValue);
        try
        {
            Directory.CreateDirectory(dir);
            using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                WriteAll.Sync(stream, Bytes.Utf8(data));
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, _statePath, overwrite: true);
            ProductionCommon.FsyncDirectory(dir);
            TryMakePrivate(_statePath);
        }
        catch (Exception)
        {
            TryDelete(temp);
            throw new RotationError("rotation state could not be saved");
        }
    }

    private static void TryMakePrivate(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch (Exception)
        {
            // Best effort, matching the references.
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception)
        {
            // Best effort cleanup.
        }
    }

    private byte[] OpenWithOldShares(byte[] blob, byte[] habitat)
    {
        var custody = new RootCustody(_oldShards, _oldMetadata);
        try
        {
            custody.Enter();
        }
        catch (Exception)
        {
            throw new RotationError("rotation re-seal failed");
        }

        try
        {
            return custody.Open(blob, _plan.OldSoma.Era, habitat);
        }
        catch (Exception)
        {
            throw new RotationError("rotation re-seal failed");
        }
        finally
        {
            custody.Exit();
        }
    }

    private int VerifyResealState(RotationState state)
    {
        if (state.Items.Count == 0)
        {
            throw new RotationError("no re-sealed items to verify");
        }

        var expected = new HashSet<string>(state.ExpectedItems, StringComparer.Ordinal);
        if (expected.Count == 0 || expected.Count != state.Items.Count)
        {
            throw new RotationError("rotation item set is incomplete or unexpected");
        }

        foreach (var id in state.Items.Keys)
        {
            if (!expected.Contains(id))
            {
                throw new RotationError("rotation item set is incomplete or unexpected");
            }
        }

        var seenEntries = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in state.Items.Values)
        {
            var key = $"{entry.OldBlob}|{entry.NewBlob}|{entry.Habitat}";
            if (!seenEntries.Add(key))
            {
                throw new RotationError("rotation item entries are duplicated");
            }
        }

        foreach (var entry in state.Items.Values)
        {
            byte[] oldBlob;
            byte[] habitat;
            byte[] newBlob;
            try
            {
                oldBlob = Bytes.HexToBytes(entry.OldBlob);
                habitat = Bytes.HexToBytes(entry.Habitat);
                newBlob = Bytes.HexToBytes(entry.NewBlob);
            }
            catch (BytesException)
            {
                throw new RotationError("rotation verification failed");
            }

            byte[] oldPlain;
            try
            {
                oldPlain = OpenWithOldShares(oldBlob, habitat);
            }
            catch (Exception)
            {
                throw new RotationError("rotation verification failed");
            }

            byte[] newPlain;
            try
            {
                newPlain = EraVault.OpenWithShares(
                    newBlob,
                    _newVaultPath,
                    _newShards,
                    _newMetadata,
                    _plan.OldSoma.Era + 1,
                    habitat);
            }
            catch (Exception)
            {
                throw new RotationError("rotation verification failed");
            }

            if (!Bytes.ConstantTimeEqual(oldPlain, newPlain))
            {
                throw new RotationError("rotation plaintext mismatch");
            }
        }

        return state.Items.Count;
    }

    private void CheckRevocationAuthorization(CanonValue? ownerAuthorization, CanonValue? quorumAuthorizations)
    {
        var policy = _revocationPolicy;
        if (policy is null)
        {
            throw new RotationError("revocation policy is not configured");
        }

        if (!Rotation.VerifyRevocationStatement(
                ownerAuthorization,
                policy.OwnerPublic,
                _plan,
                Rotation.RevocationOwnerType,
                null))
        {
            throw new RotationError("revocation owner authorization is invalid");
        }

        if (quorumAuthorizations is null || quorumAuthorizations.Kind != CanonKind.Array)
        {
            throw new RotationError("revocation quorum authorizations must be a sequence");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var statement in quorumAuthorizations.ArrayValue)
        {
            string? signerId = null;
            if (statement.Kind == CanonKind.Object &&
                statement.ObjectValue.TryGetValue("payload", out var payload) &&
                payload.Kind == CanonKind.Object &&
                payload.ObjectValue.TryGetValue("signer_id", out var signerValue) &&
                signerValue.Kind == CanonKind.String)
            {
                signerId = signerValue.StringValue;
            }

            if (signerId is null || !policy.QuorumPublics.TryGetValue(signerId, out var publicKey))
            {
                throw new RotationError("revocation quorum authorization signer is invalid");
            }

            if (seen.Contains(signerId))
            {
                throw new RotationError("revocation quorum authorization duplicates a signer");
            }

            if (!Rotation.VerifyRevocationStatement(
                    statement,
                    publicKey,
                    _plan,
                    Rotation.RevocationQuorumType,
                    signerId))
            {
                throw new RotationError("revocation quorum authorization is invalid");
            }

            seen.Add(signerId);
        }

        if (seen.Count < policy.QuorumThreshold)
        {
            throw new RotationError("revocation quorum authorization threshold not met");
        }
    }

    private void CheckVetoes(FinalizeOptions options)
    {
        var vetoes = options.Vetoes ?? [];
        var validVetoes = 0;
        foreach (var veto in vetoes)
        {
            if (!GermlineSoma.VerifyVeto(
                    veto,
                    _germlinePublic,
                    expectedActionDigest: _plan.ActionDigest,
                    expectedEra: _plan.OldSoma.Era))
            {
                throw new RotationError("veto signature or binding is invalid");
            }

            validVetoes++;
        }

        if (string.Equals(_plan.Mode, "revocation", StringComparison.Ordinal))
        {
            if (options.OwnerApproval || options.RevocationQuorum)
            {
                throw new RotationError(
                    "revocation requires signed owner and quorum proof, not caller booleans");
            }

            if (options.OwnerAuthorization is null)
            {
                throw new RotationError("revocation requires signed owner authorization");
            }

            var quorumEmpty = options.QuorumAuthorizations is null ||
                              (options.QuorumAuthorizations.Kind == CanonKind.Array &&
                               options.QuorumAuthorizations.ArrayValue.Count == 0);
            if (quorumEmpty)
            {
                throw new RotationError("revocation requires signed quorum authorizations");
            }

            CheckRevocationAuthorization(options.OwnerAuthorization, options.QuorumAuthorizations);
            return;
        }

        if (validVetoes > 0)
        {
            throw new RotationError("rotation vetoed by governance");
        }
    }

    private SomaState ApplyRotationLocked()
    {
        if (_plan.Approval is null)
        {
            throw new RotationError("malformed rotation approval payload");
        }

        try
        {
            return GermlineSoma.ApplyRotation(
                _plan.OldSoma,
                _plan.Approval,
                _plan.NewRoot,
                _germlinePublic);
        }
        catch (GermlineSomaException ex)
        {
            throw new RotationError(ex.Message);
        }
    }

    private sealed class RotationState
    {
        public string PlanId { get; init; } = string.Empty;

        public string OldCommitment { get; init; } = string.Empty;

        public string NewCommitment { get; init; } = string.Empty;

        public SortedDictionary<string, RotationItem> Items { get; init; } = new(StringComparer.Ordinal);

        public IReadOnlyList<string> ExpectedItems { get; set; } = [];

        public string ExpectedMac { get; set; } = string.Empty;

        public bool Finalized { get; set; }

        public bool Retired { get; set; }
    }
}
