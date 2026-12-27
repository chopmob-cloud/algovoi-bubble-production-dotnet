using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Base error for amphibious quorum and foam-margin policy.</summary>
public class AmphibiousException : Exception
{
    public AmphibiousException(string message) : base(message)
    {
    }
}

/// <summary>Raised when a foam-margin report is refused.</summary>
public sealed class FoamPolicyException : AmphibiousException
{
    public FoamPolicyException(string message) : base(message)
    {
    }
}

/// <summary>Registered amphibious approver.</summary>
public sealed class Approver
{
    private static readonly string[] RequiredKeys = ["approver_id", "domain", "phase", "public"];

    /// <summary>Validates and constructs an approver binding.</summary>
    public Approver(
        string? approverId,
        string? domain,
        string? phase,
        HybridPublicKey? publicKey)
    {
        Amphibious.RequireToken(approverId, "approver_id");
        Amphibious.RequireToken(domain, "domain");
        Amphibious.RequirePhase(phase);
        if (publicKey is null)
        {
            throw new AmphibiousException("approver public key is required");
        }

        ApproverId = approverId!;
        Domain = domain!;
        Phase = phase!;
        Public = publicKey;
    }

    /// <summary>Bounded approver identifier.</summary>
    public string ApproverId { get; }

    /// <summary>Bounded domain identifier.</summary>
    public string Domain { get; }

    /// <summary><c>water</c> or <c>air</c>.</summary>
    public string Phase { get; }

    /// <summary>Hybrid public key used to sign approvals.</summary>
    public HybridPublicKey Public { get; }

    /// <summary>Parses an <c>{approver_id, domain, phase, public}</c> mapping.</summary>
    public static Approver FromValue(CanonValue? value)
    {
        if (value is null || value.Kind != CanonKind.Object)
        {
            throw new AmphibiousException("registry entries must be Approver objects");
        }

        var fields = value.ObjectValue;
        if (fields.Count != RequiredKeys.Length || !RequiredKeys.All(fields.ContainsKey))
        {
            throw new AmphibiousException("registry entries must be Approver objects");
        }

        if (!TryString(fields, "approver_id", out var approverId))
        {
            throw new AmphibiousException("approver_id must be a token of 1-64 safe characters");
        }

        if (!TryString(fields, "domain", out var domain))
        {
            throw new AmphibiousException("domain must be a token of 1-64 safe characters");
        }

        if (!TryString(fields, "phase", out var phase))
        {
            throw new AmphibiousException(Amphibious.PhaseError);
        }

        HybridPublicKey publicKey;
        try
        {
            publicKey = HybridPublicKey.FromDict(fields["public"]);
        }
        catch (CryptoException)
        {
            throw new AmphibiousException("approver public key is invalid");
        }

        return new Approver(approverId, domain, phase, publicKey);
    }

    private static bool TryString(
        IReadOnlyDictionary<string, CanonValue> fields,
        string key,
        out string value)
    {
        value = string.Empty;
        if (!fields.TryGetValue(key, out var raw) || raw.Kind != CanonKind.String)
        {
            return false;
        }

        value = raw.StringValue;
        return true;
    }
}

/// <summary>Quorum evaluation options.</summary>
public sealed class QuorumOptions
{
    /// <summary>Threshold for domain distinctness.</summary>
    public long Threshold { get; init; }

    /// <summary>Optional independent minimum domain count (defaults to <see cref="Threshold"/>).</summary>
    public long? MinDomains { get; init; }

    /// <summary>Optional required phases (defaults to <see cref="Amphibious.Phases"/>).</summary>
    public IReadOnlyList<string>? RequiredPhases { get; init; }
}

/// <summary>Quorum evaluation decision.</summary>
public sealed class QuorumDecision
{
    /// <summary>Creates a decision.</summary>
    public QuorumDecision(
        bool ok,
        IReadOnlyList<string> reasons,
        IReadOnlyList<string> approvers,
        IReadOnlyList<string> domains,
        IReadOnlyList<string> phases)
    {
        Ok = ok;
        Reasons = reasons;
        Approvers = approvers;
        Domains = domains;
        Phases = phases;
    }

    /// <summary>Whether the request is approved.</summary>
    public bool Ok { get; }

    /// <summary>Refusal reasons in evaluation order.</summary>
    public IReadOnlyList<string> Reasons { get; }

    /// <summary>Accepted approver identifiers, sorted.</summary>
    public IReadOnlyList<string> Approvers { get; }

    /// <summary>Accepted domains, sorted.</summary>
    public IReadOnlyList<string> Domains { get; }

    /// <summary>Accepted phases, sorted.</summary>
    public IReadOnlyList<string> Phases { get; }

    internal static QuorumDecision Failed(string reason) =>
        new(false, [reason], [], [], []);

    /// <summary>Returns the fixture-compatible mapping shape.</summary>
    public CanonValue ToDict() => CanonValue.Object(
        ("ok", CanonValue.Bool(Ok)),
        ("reasons", CanonValue.Array(Reasons.Select(CanonValue.String))),
        ("approvers", CanonValue.Array(Approvers.Select(CanonValue.String))),
        ("domains", CanonValue.Array(Domains.Select(CanonValue.String))),
        ("phases", CanonValue.Array(Phases.Select(CanonValue.String))));
}

/// <summary>Foam-margin policy options.</summary>
public sealed class FoamOptions
{
    /// <summary>Weight threshold in (0, 1].</summary>
    public double Threshold { get; init; } = Amphibious.DefaultFoamThreshold;

    /// <summary>Optional maximum single-domain share of total weight.</summary>
    public double? MaxDomainWeight { get; init; }

    /// <summary>Optional minimum margin.</summary>
    public long? MinMargin { get; init; }

    /// <summary>Optional minimum distinct domains.</summary>
    public long? MinDomains { get; init; }
}

/// <summary>Foam-margin assessment report.</summary>
public sealed class FoamReport
{
    /// <summary>Creates a foam report.</summary>
    public FoamReport(
        bool ok,
        IReadOnlyList<string> reasons,
        double total,
        long distinctDomains,
        double maxDomainWeight,
        long? domainsToThreshold,
        long margin)
    {
        Ok = ok;
        Reasons = reasons;
        Total = total;
        DistinctDomains = distinctDomains;
        MaxDomainWeight = maxDomainWeight;
        DomainsToThreshold = domainsToThreshold;
        Margin = margin;
    }

    /// <summary>Whether the foam policy passed.</summary>
    public bool Ok { get; }

    /// <summary>Refusal reasons in evaluation order.</summary>
    public IReadOnlyList<string> Reasons { get; }

    /// <summary>Total positive domain weight.</summary>
    public double Total { get; }

    /// <summary>Distinct domain count.</summary>
    public long DistinctDomains { get; }

    /// <summary>Maximum single-domain weight divided by total weight.</summary>
    public double MaxDomainWeight { get; }

    /// <summary>Domains needed to reach threshold, if reachable.</summary>
    public long? DomainsToThreshold { get; }

    /// <summary>Threshold domains (0 when insufficient).</summary>
    public long Margin { get; }

    /// <summary>Returns the fixture-compatible mapping shape.</summary>
    public CanonValue ToDict() => CanonValue.Object(
        ("ok", CanonValue.Bool(Ok)),
        ("reasons", CanonValue.Array(Reasons.Select(CanonValue.String))),
        ("total", CanonValue.Float(Total)),
        ("distinct_domains", CanonValue.Int(DistinctDomains)),
        ("max_domain_weight", CanonValue.Float(MaxDomainWeight)),
        ("domains_to_threshold", DomainsToThreshold is { } value
            ? CanonValue.Int(value)
            : CanonValue.Null),
        ("margin", CanonValue.Int(Margin)));
}

/// <summary>
/// Amphibious (water + air) quorum and foam-margin policy overlays.
/// </summary>
public static class Amphibious
{
    /// <summary>Amphibious quorum schema identifier.</summary>
    public const string Schema = "bubble-amphibious-quorum-v1";

    /// <summary>Approval payload type.</summary>
    public const string ApprovalType = "bubble-amphibious-approval-v1";

    /// <summary>Request payload type.</summary>
    public const string RequestType = "bubble-amphibious-request-v1";

    /// <summary>Default foam-margin threshold.</summary>
    public const double DefaultFoamThreshold = 0.6;

    /// <summary>Default maximum single-domain weight.</summary>
    public const double DefaultMaxDomainWeight = 0.5;

    /// <summary>Default minimum margin.</summary>
    public const long DefaultMinMargin = 2;

    /// <summary>Default minimum distinct domains.</summary>
    public const long DefaultMinDomains = 2;

    internal const string PhaseError = "phase must be one of ('water', 'air')";

    /// <summary>Required quorum phases.</summary>
    public static readonly IReadOnlyList<string> Phases = ["water", "air"];

    private static readonly HashSet<string> RequestKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "request_id",
        "action_digest",
        "era",
        "nonce",
    };

    private static readonly HashSet<string> ApprovalKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "request_id",
        "action_digest",
        "era",
        "nonce",
        "approver_id",
        "domain",
        "phase",
    };

    private static readonly string[] BoundRequestKeys =
        ["schema", "request_id", "action_digest", "era", "nonce"];

    /// <summary>Registers a fresh approver and its hybrid key pair.</summary>
    public static (Approver Approver, HybridKeyPair KeyPair) RegisterApprover(
        string? approverId,
        string? domain,
        string? phase)
    {
        RequirePhase(phase);
        HybridKeyPair keypair;
        try
        {
            keypair = HybridKeyPair.Generate();
        }
        catch (CryptoException ex)
        {
            throw new AmphibiousException(ex.Message);
        }

        var approver = new Approver(approverId, domain, phase, keypair.Public);
        return (approver, keypair);
    }

    /// <summary>Creates a canonical amphibious quorum request mapping.</summary>
    public static CanonValue CreateRequest(
        string? requestId,
        string? actionDigest,
        long era,
        string? nonce)
    {
        if (era < 1)
        {
            throw new AmphibiousException("era must be an integer >= 1");
        }

        RequireToken(requestId, "request_id");
        RequireHex64(actionDigest, "action_digest");
        RequireToken(nonce, "nonce");
        return CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("type", CanonValue.String(RequestType)),
            ("request_id", CanonValue.String(requestId!)),
            ("action_digest", CanonValue.String(actionDigest!)),
            ("era", CanonValue.Int(era)),
            ("nonce", CanonValue.String(nonce!)));
    }

    /// <summary>Signs an approval for a request with a registered approver.</summary>
    public static CanonValue SignApproval(
        Approver? approver,
        HybridKeyPair? keypair,
        CanonValue? request)
    {
        if (approver is null)
        {
            throw new AmphibiousException("approver must be a registered Approver");
        }

        if (keypair is null || !SamePublic(keypair.Public, approver.Public))
        {
            throw new AmphibiousException("keypair does not match approver public key");
        }

        var checkedRequest = CheckRequest(request);
        var fields = checkedRequest.ObjectValue;
        if (!ProductionValues.TryIntFromValue(fields["era"], out var era))
        {
            throw new AmphibiousException("era must be an integer >= 1");
        }

        var payload = CanonValue.Object(
            ("schema", fields["schema"]),
            ("type", CanonValue.String(ApprovalType)),
            ("request_id", fields["request_id"]),
            ("action_digest", fields["action_digest"]),
            ("era", fields["era"]),
            ("nonce", fields["nonce"]),
            ("approver_id", CanonValue.String(approver.ApproverId)),
            ("domain", CanonValue.String(approver.Domain)),
            ("phase", CanonValue.String(approver.Phase)));
        try
        {
            return ProductionCommon.SignPayload(
                keypair,
                payload,
                era,
                ProductionCommon.ProductionSuite);
        }
        catch (CryptoException ex)
        {
            throw new AmphibiousException(ex.Message);
        }
    }

    /// <summary>Evaluates a quorum over a typed approver mapping.</summary>
    public static QuorumDecision EvaluateQuorum(
        CanonValue? request,
        CanonValue? approvals,
        IReadOnlyDictionary<string, Approver>? registry,
        QuorumOptions? options) =>
        EvaluateCore(request, approvals, options, () =>
        {
            if (registry is null)
            {
                throw new AmphibiousException("registry must be a mapping or iterable");
            }

            var entries = registry
                .Select(pair => (Key: (string?)pair.Key, Approver: pair.Value))
                .ToList();
            return BuildRegistry(entries);
        });

    /// <summary>Evaluates a quorum over a typed approver list.</summary>
    public static QuorumDecision EvaluateQuorum(
        CanonValue? request,
        CanonValue? approvals,
        IEnumerable<Approver>? registry,
        QuorumOptions? options) =>
        EvaluateCore(request, approvals, options, () =>
        {
            if (registry is null)
            {
                throw new AmphibiousException("registry must be a mapping or iterable");
            }

            return BuildRegistry(registry.Select(approver => (Key: (string?)null, Approver: approver)));
        });

    /// <summary>Evaluates a quorum over an untyped JSON registry list or mapping.</summary>
    public static QuorumDecision EvaluateQuorumValues(
        CanonValue? request,
        CanonValue? approvals,
        CanonValue? registry,
        QuorumOptions? options) =>
        EvaluateCore(request, approvals, options, () => BuildRegistryFromValue(registry));

    /// <summary>Assesses foam-margin policy over positive domain weights.</summary>
    public static FoamReport AssessFoamMargin(CanonValue? domainWeights, FoamOptions? options) =>
        AssessFoamMargin(
            domainWeights,
            options?.Threshold ?? DefaultFoamThreshold,
            options?.MaxDomainWeight ?? DefaultMaxDomainWeight,
            options?.MinMargin ?? DefaultMinMargin,
            options?.MinDomains ?? DefaultMinDomains);

    /// <summary>Assesses foam-margin policy over positive domain weights.</summary>
    public static FoamReport AssessFoamMargin(
        CanonValue? domainWeights,
        double threshold,
        double maxDomainWeight = DefaultMaxDomainWeight,
        long minMargin = DefaultMinMargin,
        long minDomains = DefaultMinDomains)
    {
        if (domainWeights is null || domainWeights.Kind != CanonKind.Object ||
            domainWeights.ObjectValue.Count == 0)
        {
            throw new AmphibiousException("domain_weights must be a non-empty mapping");
        }

        if (!double.IsFinite(threshold) || threshold <= 0)
        {
            throw new AmphibiousException("threshold must be a positive finite number");
        }

        if (!double.IsFinite(maxDomainWeight) || maxDomainWeight <= 0 || maxDomainWeight > 1)
        {
            throw new AmphibiousException("max_domain_weight must be in (0, 1]");
        }

        if (minMargin < 0)
        {
            throw new AmphibiousException("min_margin must be a non-negative int");
        }

        if (minDomains < 1)
        {
            throw new AmphibiousException("min_domains must be an integer >= 1");
        }

        var weights = new List<(string Domain, double Weight)>();
        foreach (var pair in domainWeights.ObjectValue)
        {
            if (!ProductionValues.IsToken(pair.Key))
            {
                throw new AmphibiousException("domain must be a token of 1-64 safe characters");
            }

            if (!ProductionValues.TryFiniteNumber(pair.Value, out var weight) || weight <= 0)
            {
                throw new AmphibiousException("every domain weight must be positive and finite");
            }

            weights.Add((pair.Key, weight));
        }

        var total = weights.Sum(item => item.Weight);
        if (!double.IsFinite(total))
        {
            throw new AmphibiousException("total domain weight must be finite");
        }

        var maxWeight = weights.Max(item => item.Weight) / total;
        var ordered = weights.Select(item => item.Weight).OrderByDescending(weight => weight).ToList();
        var running = 0.0;
        long? domainsToThreshold = null;
        for (var index = 0; index < ordered.Count; index++)
        {
            running += ordered[index];
            if (running >= threshold)
            {
                domainsToThreshold = index + 1;
                break;
            }
        }

        var reasons = new List<string>();
        long margin;
        if (total < threshold || domainsToThreshold is null)
        {
            reasons.Add("insufficient_shares");
            margin = 0;
        }
        else
        {
            margin = domainsToThreshold.Value;
            if (margin < minMargin)
            {
                reasons.Add("thin_margin");
            }
        }

        if (maxWeight > maxDomainWeight)
        {
            reasons.Add("coarsened");
        }

        if (weights.Count < minDomains)
        {
            reasons.Add("too_few_domains");
        }

        return new FoamReport(
            reasons.Count == 0,
            reasons,
            total,
            weights.Count,
            maxWeight,
            domainsToThreshold,
            margin);
    }

    /// <summary>Refuses unless a typed foam report is accepted.</summary>
    public static void AssertFoamMargin(FoamReport? report)
    {
        if (report is null || !report.Ok)
        {
            var detail = report is null ? "invalid report" : string.Join(", ", report.Reasons);
            throw new FoamPolicyException($"foam margin refused: {detail}");
        }
    }

    /// <summary>Refuses unless an untyped foam report mapping is accepted, failing closed.</summary>
    public static void AssertFoamMarginValue(CanonValue? report)
    {
        string[] required =
        [
            "ok",
            "reasons",
            "total",
            "distinct_domains",
            "max_domain_weight",
            "domains_to_threshold",
            "margin",
        ];
        if (report is null || report.Kind != CanonKind.Object)
        {
            throw new FoamPolicyException("foam margin refused: invalid report");
        }

        var fields = report.ObjectValue;
        if (!required.All(fields.ContainsKey) ||
            !fields.TryGetValue("ok", out var okValue) ||
            okValue.Kind != CanonKind.Bool)
        {
            throw new FoamPolicyException("foam margin refused: invalid report");
        }

        if (okValue.BoolValue)
        {
            return;
        }

        if (!fields.TryGetValue("reasons", out var reasonsValue) ||
            reasonsValue.Kind != CanonKind.Array)
        {
            throw new FoamPolicyException("foam margin refused: invalid report");
        }

        var reasons = reasonsValue.ArrayValue
            .Where(item => item.Kind == CanonKind.String)
            .Select(item => item.StringValue);
        throw new FoamPolicyException(
            $"foam margin refused: {string.Join(", ", reasons)}");
    }

    internal static void RequireToken(string? value, string name)
    {
        if (!ProductionValues.IsToken(value))
        {
            throw new AmphibiousException($"{name} must be a token of 1-64 safe characters");
        }
    }

    internal static void RequirePhase(string? phase)
    {
        if (phase is null || !Phases.Contains(phase, StringComparer.Ordinal))
        {
            throw new AmphibiousException(PhaseError);
        }
    }

    internal static bool SamePublic(HybridPublicKey? left, HybridPublicKey? right)
    {
        if (left is null || right is null)
        {
            return false;
        }

        return Bytes.ConstantTimeEqual(left.Classical, right.Classical) &&
            Bytes.ConstantTimeEqual(left.Pqc, right.Pqc);
    }

    private static void RequireHex64(string? value, string name)
    {
        if (!ProductionValues.IsHex64(value))
        {
            throw new AmphibiousException($"{name} must be 64 lowercase hex characters");
        }
    }

    private static QuorumDecision EvaluateCore(
        CanonValue? request,
        CanonValue? approvals,
        QuorumOptions? options,
        Func<Dictionary<string, Approver>> registryLoader)
    {
        var (threshold, minDomains, requiredPhases) = ValidateOptions(options);

        CanonValue checkedRequest;
        try
        {
            checkedRequest = CheckRequest(request);
        }
        catch (AmphibiousException)
        {
            return QuorumDecision.Failed("malformed_request");
        }

        Dictionary<string, Approver> registry;
        try
        {
            registry = registryLoader();
        }
        catch (AmphibiousException)
        {
            return QuorumDecision.Failed("malformed_registry");
        }

        if (approvals is null || approvals.Kind != CanonKind.Array)
        {
            return QuorumDecision.Failed("malformed_approvals");
        }

        var requestFields = checkedRequest.ObjectValue;
        var requestEra = ProductionValues.TryIntFromValue(requestFields["era"], out var era) ? era : 0;
        var reasons = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var accepted = new List<Approver>();
        foreach (var approval in approvals.ArrayValue)
        {
            CanonValue? payload = null;
            if (approval.Kind == CanonKind.Object &&
                approval.ObjectValue.TryGetValue("payload", out var rawPayload) &&
                rawPayload.Kind == CanonKind.Object)
            {
                payload = rawPayload;
            }

            string? approverId = null;
            if (payload is not null &&
                payload.ObjectValue.TryGetValue("approver_id", out var rawId) &&
                rawId.Kind == CanonKind.String)
            {
                approverId = rawId.StringValue;
            }

            var label = approverId ?? "unknown";
            if (approverId is null || !registry.TryGetValue(approverId, out var approver))
            {
                reasons.Add($"unregistered_approver:{label}");
                continue;
            }

            if (seen.Contains(approverId))
            {
                reasons.Add($"duplicate_approver:{approverId}");
                continue;
            }

            seen.Add(approverId);
            if (!ProductionCommon.VerifySignedStatement(
                    approval,
                    approver.Public,
                    requestEra,
                    ProductionCommon.ProductionSuite))
            {
                reasons.Add($"invalid_approval:{approverId}");
                continue;
            }

            if (payload is null)
            {
                reasons.Add($"invalid_approval:{approverId}");
                continue;
            }

            var payloadFields = payload.ObjectValue;
            if (payloadFields.Count != ApprovalKeys.Count ||
                !payloadFields.Keys.All(ApprovalKeys.Contains))
            {
                reasons.Add($"invalid_approval:{approverId}");
                continue;
            }

            var mismatch = false;
            foreach (var key in BoundRequestKeys)
            {
                if (!payloadFields.TryGetValue(key, out var left) ||
                    !requestFields.TryGetValue(key, out var right) ||
                    !ProductionValues.ValuesEqual(left, right))
                {
                    mismatch = true;
                    break;
                }
            }

            if (mismatch)
            {
                reasons.Add($"invalid_approval:{approverId}");
                continue;
            }

            if (!string.Equals(StringField(payloadFields, "schema"), Schema, StringComparison.Ordinal) ||
                !string.Equals(StringField(payloadFields, "type"), ApprovalType, StringComparison.Ordinal) ||
                !string.Equals(
                    StringField(payloadFields, "approver_id"),
                    approver.ApproverId,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    StringField(payloadFields, "domain"),
                    approver.Domain,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    StringField(payloadFields, "phase"),
                    approver.Phase,
                    StringComparison.Ordinal))
            {
                reasons.Add($"invalid_approval:{approverId}");
                continue;
            }

            accepted.Add(approver);
        }

        var phases = accepted
            .Select(approver => approver.Phase)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(phase => phase, StringComparer.Ordinal)
            .ToList();
        var domains = accepted
            .Select(approver => approver.Domain)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(domain => domain, StringComparer.Ordinal)
            .ToList();
        foreach (var phase in requiredPhases
                     .Distinct(StringComparer.Ordinal)
                     .OrderBy(item => item, StringComparer.Ordinal))
        {
            if (!phases.Contains(phase, StringComparer.Ordinal))
            {
                reasons.Add($"missing_phase:{phase}");
            }
        }

        var needDomains = Math.Max(threshold, minDomains);
        if (domains.Count < needDomains)
        {
            reasons.Add($"insufficient_domains:{domains.Count}<{needDomains}");
        }

        var approvers = accepted
            .Select(approver => approver.ApproverId)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();
        return new QuorumDecision(reasons.Count == 0, reasons, approvers, domains, phases);
    }

    private static (long Threshold, long MinDomains, List<string> RequiredPhases) ValidateOptions(
        QuorumOptions? options)
    {
        var threshold = options?.Threshold ?? 0;
        if (threshold < 1)
        {
            throw new AmphibiousException("threshold must be an integer >= 1");
        }

        var minDomains = options?.MinDomains ?? threshold;
        if (minDomains < 1)
        {
            throw new AmphibiousException("min_domains must be an integer >= 1");
        }

        var required = options?.RequiredPhases is null
            ? Phases.ToList()
            : options.RequiredPhases.ToList();
        if (required.Count == 0 ||
            required.Any(phase => phase is null || !Phases.Contains(phase, StringComparer.Ordinal)))
        {
            throw new AmphibiousException("required_phases must be a non-empty subset of PHASES");
        }

        if (required.Distinct(StringComparer.Ordinal).Count() != required.Count)
        {
            throw new AmphibiousException("required_phases must not contain duplicates");
        }

        return (threshold, minDomains, required);
    }

    private static CanonValue CheckRequest(CanonValue? request)
    {
        if (request is null || request.Kind != CanonKind.Object)
        {
            throw new AmphibiousException("malformed request shape");
        }

        var fields = request.ObjectValue;
        if (fields.Count != RequestKeys.Count || !fields.Keys.All(RequestKeys.Contains))
        {
            throw new AmphibiousException("malformed request shape");
        }

        if (!string.Equals(StringField(fields, "schema"), Schema, StringComparison.Ordinal) ||
            !string.Equals(StringField(fields, "type"), RequestType, StringComparison.Ordinal))
        {
            throw new AmphibiousException("wrong request schema or type");
        }

        if (!ProductionValues.TryStrictIntFromValue(Field(fields, "era"), out var era))
        {
            throw new AmphibiousException("era must be an integer >= 1");
        }

        var requestId = StringField(fields, "request_id");
        var actionDigest = StringField(fields, "action_digest");
        var nonce = StringField(fields, "nonce");
        return CreateRequest(requestId, actionDigest, era, nonce);
    }

    private static Dictionary<string, Approver> BuildRegistry(
        IEnumerable<(string? Key, Approver Approver)> entries)
    {
        var output = new Dictionary<string, Approver>(StringComparer.Ordinal);
        foreach (var (key, approver) in entries)
        {
            if (approver is null)
            {
                throw new AmphibiousException("registry entries must be Approver objects");
            }

            if (key is not null)
            {
                if (!string.Equals(key, approver.ApproverId, StringComparison.Ordinal))
                {
                    throw new AmphibiousException("registry keys must match approver_id");
                }
            }
            else if (output.ContainsKey(approver.ApproverId))
            {
                throw new AmphibiousException(
                    $"duplicate registry approver: {approver.ApproverId}");
            }

            foreach (var prior in output.Values)
            {
                if (SamePublic(prior.Public, approver.Public))
                {
                    throw new AmphibiousException(
                        "duplicate approver public key across registry entries");
                }
            }

            output[approver.ApproverId] = approver;
        }

        return output;
    }

    private static Dictionary<string, Approver> BuildRegistryFromValue(CanonValue? registry)
    {
        if (registry is null)
        {
            throw new AmphibiousException("registry must be a mapping or iterable");
        }

        var entries = new List<(string? Key, Approver Approver)>();
        if (registry.Kind == CanonKind.Object)
        {
            foreach (var pair in registry.ObjectValue)
            {
                Approver approver;
                try
                {
                    approver = Approver.FromValue(pair.Value);
                }
                catch (AmphibiousException)
                {
                    throw new AmphibiousException("registry entries must be Approver objects");
                }

                if (!string.Equals(pair.Key, approver.ApproverId, StringComparison.Ordinal))
                {
                    throw new AmphibiousException("registry keys must match approver_id");
                }

                entries.Add((pair.Key, approver));
            }
        }
        else if (registry.Kind == CanonKind.Array)
        {
            foreach (var item in registry.ArrayValue)
            {
                try
                {
                    entries.Add((null, Approver.FromValue(item)));
                }
                catch (AmphibiousException)
                {
                    throw new AmphibiousException("registry entries must be Approver objects");
                }
            }
        }
        else
        {
            throw new AmphibiousException("registry must be a mapping or iterable");
        }

        return BuildRegistry(entries);
    }

    private static CanonValue? Field(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) ? value : null;

    private static string? StringField(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) && value.Kind == CanonKind.String
            ? value.StringValue
            : null;
}