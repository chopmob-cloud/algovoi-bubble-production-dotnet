using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Base error for the germline/soma overlay.</summary>
public class GermlineSomaException : Exception
{
    public GermlineSomaException(string message) : base(message)
    {
    }
}

/// <summary>Raised when a rotation approval is invalid for this soma state.</summary>
public sealed class RotationException : GermlineSomaException
{
    public RotationException(string message) : base(message)
    {
    }
}

/// <summary>Operational soma root state.</summary>
public sealed class SomaState
{
    private readonly byte[] _root;

    /// <summary>Validates and constructs a soma state.</summary>
    public SomaState(byte[]? root, long generation = 0, long era = 1)
    {
        if (root is null || root.Length != GermlineSoma.RootBytes)
        {
            throw new GermlineSomaException("soma root must be exactly 32 bytes");
        }

        if (generation < 0)
        {
            throw new GermlineSomaException("generation must be a non-negative int");
        }

        if (era < 1)
        {
            throw new GermlineSomaException("era must be an integer >= 1");
        }

        _root = (byte[])root.Clone();
        Generation = generation;
        Era = era;
    }

    /// <summary>Returns a copy of the 32-byte soma root.</summary>
    public byte[] Root => (byte[])_root.Clone();

    /// <summary>Monotonic lineage generation.</summary>
    public long Generation { get; }

    /// <summary>Current era (&gt;= 1).</summary>
    public long Era { get; }

    /// <summary>Returns the hex SHA-256 commitment of the soma root.</summary>
    public string Commitment() => EraKdf.Sha256Hex(_root);

    /// <summary>Returns the era key for <paramref name="era"/> or the current era.</summary>
    public byte[] EraKey(long? era = null)
    {
        var target = era ?? Era;
        if (target < 1)
        {
            throw new GermlineSomaException("era must be an integer >= 1");
        }

        try
        {
            return BubbleLife.KeyAt(_root, target);
        }
        catch (LifeException ex)
        {
            throw new GermlineSomaException(ex.Message);
        }
    }
}

/// <summary>Governance signing authority; never exposes a root or era key.</summary>
public sealed class GermlineAuthority
{
    private readonly HybridKeyPair _keypair;

    /// <summary>Builds an authority from <paramref name="keypair"/>, or a fresh key pair when null.</summary>
    public GermlineAuthority(HybridKeyPair? keypair = null)
    {
        _keypair = keypair ?? HybridKeyPair.Generate();
    }

    /// <summary>Returns the governance public key.</summary>
    public HybridPublicKey Public => _keypair.Public;

    internal HybridKeyPair Keypair => _keypair;

    /// <summary>Redacted representation; never exposes private material.</summary>
    public override string ToString() => "GermlineAuthority(<governance key hidden>)";
}

/// <summary>
/// Germline/soma split: governance custody is independent of operational
/// roots. The germline key signs rotation approvals and vetoes only.
/// </summary>
public static class GermlineSoma
{
    /// <summary>Germline/soma schema identifier.</summary>
    public const string Schema = "bubble-germline-soma-v1";

    /// <summary>Soma root length in bytes.</summary>
    public const int RootBytes = 32;

    /// <summary>Maximum reason length in code points.</summary>
    public const int MaxReasonLen = 256;

    /// <summary>Rotation approval payload type.</summary>
    public const string RotationType = "germline-soma-rotation-v1";

    /// <summary>Veto payload type.</summary>
    public const string VetoType = "germline-soma-veto-v1";

    private static readonly HashSet<string> VetoKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "action_digest",
        "era",
        "reason",
    };

    /// <summary>Builds a germline authority, generating a random key pair when omitted.</summary>
    public static GermlineAuthority CreateGermline(HybridKeyPair? keypair = null) =>
        new(keypair);

    /// <summary>Returns 32 random soma root bytes.</summary>
    public static byte[] CreateSomaRoot() => Bytes.RandomBytes(RootBytes);

    /// <summary>Creates a soma state, generating a random root when omitted.</summary>
    public static SomaState CreateSoma(byte[]? root = null, long era = 1, long generation = 0) =>
        new(root ?? CreateSomaRoot(), generation, era);

    /// <summary>Signs a germline rotation approval for the next soma root.</summary>
    public static CanonValue ApproveRotation(
        GermlineAuthority? germline,
        SomaState? soma,
        byte[]? newSomaRoot,
        string? reason)
    {
        if (germline is null)
        {
            throw new GermlineSomaException("germline must be a GermlineAuthority");
        }

        if (soma is null)
        {
            throw new GermlineSomaException("soma must be a SomaState");
        }

        RequireRoot(newSomaRoot, "new soma root");
        if (!ProductionValues.ValidReason(reason, MaxReasonLen))
        {
            throw new GermlineSomaException("reason must be a non-empty bounded string");
        }

        var payload = CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("type", CanonValue.String(RotationType)),
            ("generation", CanonValue.Int(soma.Generation + 1)),
            ("old_commitment", CanonValue.String(soma.Commitment())),
            ("new_commitment", CanonValue.String(EraKdf.Sha256Hex(newSomaRoot!))),
            ("old_era", CanonValue.Int(soma.Era)),
            ("new_era", CanonValue.Int(soma.Era + 1)),
            ("reason", CanonValue.String(reason!)));
        try
        {
            return ProductionCommon.SignPayload(
                germline.Keypair,
                payload,
                soma.Era,
                ProductionCommon.ProductionSuite);
        }
        catch (CryptoException ex)
        {
            throw new GermlineSomaException(ex.Message);
        }
    }

    /// <summary>Verifies a rotation approval and returns the rotated soma state.</summary>
    public static SomaState ApplyRotation(
        SomaState? soma,
        CanonValue? approval,
        byte[]? newSomaRoot,
        HybridPublicKey? germlinePublic,
        string? expectedType = RotationType)
    {
        if (soma is null)
        {
            throw new RotationException("soma must be a SomaState");
        }

        if (!string.Equals(expectedType, RotationType, StringComparison.Ordinal))
        {
            throw new RotationException("unsupported approval type");
        }

        if (germlinePublic is null)
        {
            throw new RotationException("germline public key is required");
        }

        var newRoot = RequireRoot(newSomaRoot, "new soma root");
        if (approval is null ||
            !ProductionCommon.VerifySignedStatement(
                approval,
                germlinePublic,
                soma.Era,
                ProductionCommon.ProductionSuite))
        {
            throw new RotationException("rotation approval signature is invalid");
        }

        if (!approval.ObjectValue.TryGetValue("payload", out var payload) ||
            payload.Kind != CanonKind.Object)
        {
            throw new RotationException("malformed rotation approval payload");
        }

        var fields = payload.ObjectValue;
        if (!string.Equals(StringField(fields, "schema"), Schema, StringComparison.Ordinal) ||
            !string.Equals(StringField(fields, "type"), RotationType, StringComparison.Ordinal))
        {
            throw new RotationException("wrong approval schema or type");
        }

        if (!ProductionValues.TryIntFromValue(Field(fields, "generation"), out var generation) ||
            generation != soma.Generation + 1)
        {
            throw new RotationException("rotation generation is not the next generation");
        }

        if (!string.Equals(
                StringField(fields, "old_commitment"),
                soma.Commitment(),
                StringComparison.Ordinal))
        {
            throw new RotationException("rotation approval names a different old soma");
        }

        if (!string.Equals(
                StringField(fields, "new_commitment"),
                EraKdf.Sha256Hex(newRoot),
                StringComparison.Ordinal))
        {
            throw new RotationException("new soma root does not match approved commitment");
        }

        if (!ProductionValues.TryIntFromValue(Field(fields, "old_era"), out var oldEra) ||
            !ProductionValues.TryIntFromValue(Field(fields, "new_era"), out var newEra) ||
            oldEra != soma.Era ||
            newEra != soma.Era + 1)
        {
            throw new RotationException("rotation era transition is invalid");
        }

        if (!ProductionValues.ValidReason(StringField(fields, "reason"), MaxReasonLen))
        {
            throw new RotationException("rotation reason is invalid");
        }

        return new SomaState(newRoot, soma.Generation + 1, soma.Era + 1);
    }

    /// <summary>Returns the payload digest of a rotation approval.</summary>
    public static string ApprovalDigest(CanonValue? approval)
    {
        if (approval is null ||
            approval.Kind != CanonKind.Object ||
            !approval.ObjectValue.TryGetValue("payload", out var payload) ||
            payload.Kind != CanonKind.Object)
        {
            throw new GermlineSomaException("malformed rotation approval payload");
        }

        try
        {
            return ProductionCommon.PayloadDigest(payload);
        }
        catch (CryptoException ex)
        {
            throw new GermlineSomaException(ex.Message);
        }
    }

    /// <summary>Signs a governance veto over one action digest; callers must enforce it.</summary>
    public static CanonValue SignVeto(
        GermlineAuthority? germline,
        string? actionDigest,
        long era,
        string? reason)
    {
        if (germline is null)
        {
            throw new GermlineSomaException("germline must be a GermlineAuthority");
        }

        if (!ProductionValues.IsHex64(actionDigest))
        {
            throw new GermlineSomaException("action_digest must be 64 lowercase hex characters");
        }

        if (era < 1)
        {
            throw new GermlineSomaException("era must be an integer >= 1");
        }

        if (!ProductionValues.ValidReason(reason, MaxReasonLen))
        {
            throw new GermlineSomaException("reason must be a non-empty bounded string");
        }

        var payload = CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("type", CanonValue.String(VetoType)),
            ("action_digest", CanonValue.String(actionDigest!)),
            ("era", CanonValue.Int(era)),
            ("reason", CanonValue.String(reason!)));
        try
        {
            return ProductionCommon.SignPayload(
                germline.Keypair,
                payload,
                era,
                ProductionCommon.ProductionSuite);
        }
        catch (CryptoException ex)
        {
            throw new GermlineSomaException(ex.Message);
        }
    }

    /// <summary>Verifies a germline veto statement, failing closed.</summary>
    public static bool VerifyVeto(
        CanonValue? statement,
        HybridPublicKey? germlinePublic,
        string? expectedActionDigest = null,
        long? expectedEra = null)
    {
        try
        {
            if (statement is null || statement.Kind != CanonKind.Object)
            {
                return false;
            }

            if (!statement.ObjectValue.TryGetValue("payload", out var payload) ||
                payload.Kind != CanonKind.Object)
            {
                return false;
            }

            var fields = payload.ObjectValue;
            if (fields.Count != VetoKeys.Count || !fields.Keys.All(VetoKeys.Contains))
            {
                return false;
            }

            if (!string.Equals(StringField(fields, "schema"), Schema, StringComparison.Ordinal) ||
                !string.Equals(StringField(fields, "type"), VetoType, StringComparison.Ordinal))
            {
                return false;
            }

            var actionDigest = StringField(fields, "action_digest");
            if (!ProductionValues.IsHex64(actionDigest))
            {
                return false;
            }

            if (!ProductionValues.TryStrictIntFromValue(Field(fields, "era"), out var era) || era < 1)
            {
                return false;
            }

            if (!ProductionValues.ValidReason(StringField(fields, "reason"), MaxReasonLen))
            {
                return false;
            }

            if (expectedActionDigest is not null &&
                !string.Equals(actionDigest, expectedActionDigest, StringComparison.Ordinal))
            {
                return false;
            }

            if (expectedEra is { } expected && era != expected)
            {
                return false;
            }

            return ProductionCommon.VerifySignedStatement(
                statement,
                germlinePublic,
                era,
                ProductionCommon.ProductionSuite);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static byte[] RequireRoot(byte[]? value, string name)
    {
        if (value is null || value.Length != RootBytes)
        {
            throw new GermlineSomaException($"{name} must be exactly 32 bytes");
        }

        return (byte[])value.Clone();
    }

    private static CanonValue? Field(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) ? value : null;

    private static string? StringField(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) && value.Kind == CanonKind.String
            ? value.StringValue
            : null;
}