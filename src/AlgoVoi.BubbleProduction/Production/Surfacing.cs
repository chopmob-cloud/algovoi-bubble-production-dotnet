using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised for surfacing records, monitoring and burst receipts.</summary>
public class SurfacingException : Exception
{
    public SurfacingException(string message) : base(message)
    {
    }
}

/// <summary>Registered custodian share authority.</summary>
public sealed class Custodian
{
    private static readonly string[] RequiredKeys =
        ["custodian_id", "domain", "share_commitment", "public"];

    /// <summary>Validates and constructs a custodian binding.</summary>
    public Custodian(
        string? custodianId,
        string? domain,
        string? shareCommitment,
        HybridPublicKey? publicKey)
    {
        Surfacing.RequireToken(custodianId, "custodian_id");
        Surfacing.RequireToken(domain, "domain");
        Surfacing.RequireHex64(shareCommitment, "share_commitment");
        if (publicKey is null)
        {
            throw new SurfacingException("custodian public key is required");
        }

        CustodianId = custodianId!;
        Domain = domain!;
        ShareCommitment = shareCommitment!;
        Public = publicKey;
    }

    /// <summary>Bounded custodian identifier.</summary>
    public string CustodianId { get; }

    /// <summary>Bounded domain identifier.</summary>
    public string Domain { get; }

    /// <summary>64-character lower-case hex share commitment.</summary>
    public string ShareCommitment { get; }

    /// <summary>Hybrid public key used to sign surfacing records.</summary>
    public HybridPublicKey Public { get; }

    /// <summary>Parses a <c>{custodian_id, domain, share_commitment, public}</c> mapping.</summary>
    public static Custodian FromValue(CanonValue? value)
    {
        const string shape =
            "custodian must be a mapping with custodian_id, domain, share_commitment and public";
        if (value is null || value.Kind != CanonKind.Object)
        {
            throw new SurfacingException(shape);
        }

        var fields = value.ObjectValue;
        if (fields.Count != RequiredKeys.Length || !RequiredKeys.All(fields.ContainsKey))
        {
            throw new SurfacingException(shape);
        }

        if (!TryString(fields, "custodian_id", out var custodianId))
        {
            throw new SurfacingException("custodian_id must be a token of 1-64 safe characters");
        }

        if (!TryString(fields, "domain", out var domain))
        {
            throw new SurfacingException("domain must be a token of 1-64 safe characters");
        }

        if (!TryString(fields, "share_commitment", out var shareCommitment))
        {
            throw new SurfacingException("share_commitment must be 64 lowercase hex characters");
        }

        HybridPublicKey publicKey;
        try
        {
            publicKey = HybridPublicKey.FromDict(fields["public"]);
        }
        catch (CryptoException)
        {
            throw new SurfacingException("custodian public key is invalid");
        }

        return new Custodian(custodianId, domain, shareCommitment, publicKey);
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

/// <summary>Surfacing completeness report for one era.</summary>
public sealed class SurfacingReport
{
    /// <summary>Creates a report.</summary>
    public SurfacingReport(
        long era,
        bool ok,
        IReadOnlyList<string> surfaced,
        IReadOnlyList<string> missing,
        IReadOnlyList<string> quarantined,
        bool requiresRotation,
        bool sharesDestroyed = false,
        bool destructionIndependent = true)
    {
        Era = era;
        Ok = ok;
        Surfaced = surfaced;
        Missing = missing;
        Quarantined = quarantined;
        RequiresRotation = requiresRotation;
        SharesDestroyed = sharesDestroyed;
        DestructionIndependent = destructionIndependent;
    }

    /// <summary>Evaluated era.</summary>
    public long Era { get; }

    /// <summary>Whether every registered custodian surfaced for the era.</summary>
    public bool Ok { get; }

    /// <summary>Domains that surfaced.</summary>
    public IReadOnlyList<string> Surfaced { get; }

    /// <summary>Registered domains that did not surface.</summary>
    public IReadOnlyList<string> Missing { get; }

    /// <summary>Quarantined domains (equal to <see cref="Missing"/>).</summary>
    public IReadOnlyList<string> Quarantined { get; }

    /// <summary>Whether rotation is required.</summary>
    public bool RequiresRotation { get; }

    /// <summary>Always false: the monitor never destroys shares.</summary>
    public bool SharesDestroyed { get; }

    /// <summary>Always true: destruction is independent of surfacing.</summary>
    public bool DestructionIndependent { get; }

    /// <summary>Returns the fixture-compatible mapping shape.</summary>
    public CanonValue ToDict() => CanonValue.Object(
        ("era", CanonValue.Int(Era)),
        ("ok", CanonValue.Bool(Ok)),
        ("surfaced", CanonValue.Array(Surfaced.Select(CanonValue.String))),
        ("missing", CanonValue.Array(Missing.Select(CanonValue.String))),
        ("quarantined", CanonValue.Array(Quarantined.Select(CanonValue.String))),
        ("requires_rotation", CanonValue.Bool(RequiresRotation)),
        ("shares_destroyed", CanonValue.Bool(SharesDestroyed)),
        ("destruction_independent", CanonValue.Bool(DestructionIndependent)));
}

/// <summary>Verifies surfacing records; missing records never destroy shares.</summary>
public sealed class SurfacingMonitor
{
    private static readonly HashSet<string> SurfacingKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "custodian_id",
        "domain",
        "share_commitment",
        "era",
        "counter",
    };

    private static readonly HashSet<string> BurstKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "custodian_id",
        "domain",
        "share_commitment",
        "era",
        "last_counter",
        "reason",
    };

    private readonly object _gate = new();
    private readonly Dictionary<string, Custodian> _custodians;
    private readonly bool _requireAnchor;
    private readonly Dictionary<string, long> _lastCounter = new(StringComparer.Ordinal);
    private readonly HashSet<(string Domain, long Era)> _surfaced = [];

    /// <summary>Builds a monitor from an ordered list of custodians.</summary>
    public SurfacingMonitor(IEnumerable<Custodian>? registry, bool requireAnchor = true)
    {
        if (registry is null)
        {
            throw new SurfacingException("registry must be a mapping or iterable");
        }

        var items = registry.ToList();
        _custodians = ValidateEntries(items.Select(custodian => (Key: (string?)null, Custodian: custodian)));
        _requireAnchor = requireAnchor;
    }

    /// <summary>Builds a monitor from a mapping keyed by custodian identifier.</summary>
    public SurfacingMonitor(
        IReadOnlyDictionary<string, Custodian>? registry,
        bool requireAnchor = true)
    {
        if (registry is null)
        {
            throw new SurfacingException("registry must be a mapping or iterable");
        }

        var items = registry
            .Select(pair => (Key: (string?)pair.Key, Custodian: pair.Value))
            .ToList();
        _custodians = ValidateEntries(items);
        _requireAnchor = requireAnchor;
    }

    private SurfacingMonitor(Dictionary<string, Custodian> custodians, bool requireAnchor)
    {
        _custodians = custodians;
        _requireAnchor = requireAnchor;
    }

    /// <summary>Parses a JSON array list or object mapping registry.</summary>
    public static SurfacingMonitor FromCanonRegistry(CanonValue? registry, bool requireAnchor = true)
    {
        if (registry is null)
        {
            throw new SurfacingException("registry must be a mapping or iterable");
        }

        var items = new List<(string? Key, Custodian Custodian)>();
        if (registry.Kind == CanonKind.Array)
        {
            foreach (var item in registry.ArrayValue)
            {
                try
                {
                    items.Add((null, Custodian.FromValue(item)));
                }
                catch (SurfacingException)
                {
                    throw new SurfacingException("registry entries must be Custodian objects");
                }
            }
        }
        else if (registry.Kind == CanonKind.Object)
        {
            foreach (var pair in registry.ObjectValue)
            {
                Custodian custodian;
                try
                {
                    custodian = Custodian.FromValue(pair.Value);
                }
                catch (SurfacingException)
                {
                    throw new SurfacingException("registry entries must be Custodian objects");
                }

                if (!string.Equals(pair.Key, custodian.CustodianId, StringComparison.Ordinal))
                {
                    throw new SurfacingException("registry keys must match custodian_id");
                }

                items.Add((pair.Key, custodian));
            }
        }
        else
        {
            throw new SurfacingException("registry must be a mapping or iterable");
        }

        return new SurfacingMonitor(ValidateEntries(items), requireAnchor);
    }

    private static Dictionary<string, Custodian> ValidateEntries(
        IEnumerable<(string? Key, Custodian Custodian)> entries)
    {
        var custodians = new Dictionary<string, Custodian>(StringComparer.Ordinal);
        var seen = new List<Custodian>();
        foreach (var (key, custodian) in entries)
        {
            if (custodian is null)
            {
                throw new SurfacingException("registry entries must be Custodian objects");
            }

            if (key is not null && !string.Equals(key, custodian.CustodianId, StringComparison.Ordinal))
            {
                throw new SurfacingException("registry keys must match custodian_id");
            }

            if (custodians.ContainsKey(custodian.CustodianId))
            {
                throw new SurfacingException($"duplicate custodian: {custodian.CustodianId}");
            }

            foreach (var prior in seen)
            {
                if (string.Equals(prior.Domain, custodian.Domain, StringComparison.Ordinal))
                {
                    throw new SurfacingException($"duplicate custodian domain: {custodian.Domain}");
                }

                if (Surfacing.SamePublic(prior.Public, custodian.Public))
                {
                    throw new SurfacingException(
                        "duplicate custodian public key across registry entries");
                }
            }

            seen.Add(custodian);
            custodians[custodian.CustodianId] = custodian;
        }

        if (custodians.Count == 0)
        {
            throw new SurfacingException("registry must not be empty");
        }

        return custodians;
    }

    /// <summary>
    /// Submits a signed surfacing record and returns its payload digest. The
    /// record is anchored before acceptance; a missing or mismatched anchor
    /// leaves the monitor unchanged.
    /// </summary>
    public string Submit(CanonValue? record, Func<string, CanonValue>? anchor = null)
    {
        if (record is null || record.Kind != CanonKind.Object)
        {
            throw new SurfacingException("record must be a signed statement");
        }

        if (!record.ObjectValue.TryGetValue("payload", out var payload) ||
            payload.Kind != CanonKind.Object)
        {
            throw new SurfacingException("malformed surfacing record payload");
        }

        var fields = payload.ObjectValue;
        if (fields.Count != SurfacingKeys.Count || !fields.Keys.All(SurfacingKeys.Contains))
        {
            throw new SurfacingException("malformed surfacing record payload");
        }

        var custodianId = StringField(fields, "custodian_id");
        if (custodianId is null || !_custodians.TryGetValue(custodianId, out var custodian))
        {
            throw new SurfacingException("unregistered custodian");
        }

        if (!ProductionValues.TryStrictIntFromValue(Field(fields, "era"), out var era) || era < 1)
        {
            throw new SurfacingException("era must be an integer >= 1");
        }

        if (!ProductionValues.TryStrictIntFromValue(Field(fields, "counter"), out var counter) || counter < 1)
        {
            throw new SurfacingException("counter must be an integer >= 1");
        }

        if (!string.Equals(StringField(fields, "schema"), Surfacing.Schema, StringComparison.Ordinal) ||
            !string.Equals(StringField(fields, "type"), Surfacing.SurfacingType, StringComparison.Ordinal))
        {
            throw new SurfacingException("wrong surfacing schema or type");
        }

        if (!string.Equals(StringField(fields, "domain"), custodian.Domain, StringComparison.Ordinal) ||
            !string.Equals(
                StringField(fields, "share_commitment"),
                custodian.ShareCommitment,
                StringComparison.Ordinal))
        {
            throw new SurfacingException("record does not match registered custodian binding");
        }

        if (!ProductionCommon.VerifySignedStatement(
                record,
                custodian.Public,
                era,
                ProductionCommon.ProductionSuite))
        {
            throw new SurfacingException("surfacing signature is invalid");
        }

        lock (_gate)
        {
            if (_lastCounter.TryGetValue(custodianId, out var last) && counter <= last)
            {
                throw new SurfacingException("surfacing counter is not strictly increasing");
            }

            string digest;
            try
            {
                digest = ProductionCommon.PayloadDigest(payload);
            }
            catch (CryptoException ex)
            {
                throw new SurfacingException(ex.Message);
            }

            if (_requireAnchor && anchor is null)
            {
                throw new SurfacingException("an external anchor is required before acceptance");
            }

            if (anchor is not null)
            {
                CanonValue? receipt;
                try
                {
                    receipt = anchor(digest);
                }
                catch (Exception)
                {
                    throw new SurfacingException("anchor failed; record refused");
                }

                if (receipt is null || receipt.Kind != CanonKind.Object)
                {
                    throw new SurfacingException("anchor receipt must be a mapping");
                }

                var receiptFields = receipt.ObjectValue;
                var receiptDigest = StringField(receiptFields, "digest");
                if (!string.Equals(receiptDigest, digest, StringComparison.Ordinal))
                {
                    throw new SurfacingException("anchor receipt does not bind this record");
                }

                var anchorId = StringField(receiptFields, "anchor_id");
                if (anchorId is null || string.IsNullOrWhiteSpace(anchorId))
                {
                    throw new SurfacingException("anchor receipt must identify its anchor");
                }
            }

            _lastCounter[custodianId] = counter;
            _surfaced.Add((custodian.Domain, era));
            return digest;
        }
    }

    /// <summary>Evaluates surfacing completeness for an era.</summary>
    public SurfacingReport Evaluate(long era)
    {
        if (era < 1)
        {
            throw new SurfacingException("era must be an integer >= 1");
        }

        lock (_gate)
        {
            var domains = _custodians.Values
                .Select(custodian => custodian.Domain)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(domain => domain, StringComparer.Ordinal)
                .ToList();
            var surfaced = new List<string>();
            var missing = new List<string>();
            foreach (var domain in domains)
            {
                if (_surfaced.Contains((domain, era)))
                {
                    surfaced.Add(domain);
                }
                else
                {
                    missing.Add(domain);
                }
            }

            return new SurfacingReport(
                era,
                missing.Count == 0,
                surfaced,
                missing,
                missing.ToList(),
                missing.Count != 0,
                sharesDestroyed: false,
                destructionIndependent: true);
        }
    }

    private static CanonValue? Field(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) ? value : null;

    private static string? StringField(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) && value.Kind == CanonKind.String
            ? value.StringValue
            : null;
}

/// <summary>Surfacing records and burst receipts for custody visibility.</summary>
public static class Surfacing
{
    /// <summary>Surfacing schema identifier.</summary>
    public const string Schema = "bubble-surfacing-v1";

    /// <summary>Record payload type.</summary>
    public const string SurfacingType = "bubble-surfacing-record-v1";

    /// <summary>Burst receipt payload type.</summary>
    public const string BurstType = "bubble-burst-receipt-v1";

    /// <summary>Maximum reason length in code points.</summary>
    public const int MaxReasonLen = 256;

    private static readonly HashSet<string> BurstKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "custodian_id",
        "domain",
        "share_commitment",
        "era",
        "last_counter",
        "reason",
    };

    private static readonly HashSet<string> SurfacingKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "custodian_id",
        "domain",
        "share_commitment",
        "era",
        "counter",
    };

    /// <summary>Registers a fresh custodian and its hybrid key pair.</summary>
    public static (Custodian Custodian, HybridKeyPair KeyPair) RegisterCustodian(
        string? custodianId,
        string? domain,
        string? shareCommitment)
    {
        HybridKeyPair keypair;
        try
        {
            keypair = HybridKeyPair.Generate();
        }
        catch (CryptoException ex)
        {
            throw new SurfacingException(ex.Message);
        }

        var custodian = new Custodian(custodianId, domain, shareCommitment, keypair.Public);
        return (custodian, keypair);
    }

    /// <summary>Builds and signs a surfacing record.</summary>
    public static CanonValue MakeSurfacingRecord(
        Custodian? custodian,
        HybridKeyPair? keypair,
        long era,
        long counter)
    {
        CheckPair(custodian, keypair);
        if (era < 1)
        {
            throw new SurfacingException("era must be an integer >= 1");
        }

        if (counter < 1)
        {
            throw new SurfacingException("counter must be an integer >= 1");
        }

        var payload = CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("type", CanonValue.String(SurfacingType)),
            ("custodian_id", CanonValue.String(custodian!.CustodianId)),
            ("domain", CanonValue.String(custodian.Domain)),
            ("share_commitment", CanonValue.String(custodian.ShareCommitment)),
            ("era", CanonValue.Int(era)),
            ("counter", CanonValue.Int(counter)));
        return Sign(keypair!, payload, era);
    }

    /// <summary>Verifies a surfacing record, failing closed.</summary>
    public static bool VerifySurfacingRecord(CanonValue? record, Custodian? custodian)
    {
        try
        {
            if (custodian is null || record is null || record.Kind != CanonKind.Object)
            {
                return false;
            }

            if (!record.ObjectValue.TryGetValue("payload", out var payload) ||
                payload.Kind != CanonKind.Object)
            {
                return false;
            }

            var fields = payload.ObjectValue;
            if (fields.Count != SurfacingKeys.Count || !fields.Keys.All(SurfacingKeys.Contains))
            {
                return false;
            }

            if (!string.Equals(StringField(fields, "schema"), Schema, StringComparison.Ordinal) ||
                !string.Equals(StringField(fields, "type"), SurfacingType, StringComparison.Ordinal))
            {
                return false;
            }

            if (!string.Equals(
                    StringField(fields, "custodian_id"),
                    custodian.CustodianId,
                    StringComparison.Ordinal) ||
                !string.Equals(StringField(fields, "domain"), custodian.Domain, StringComparison.Ordinal) ||
                !string.Equals(
                    StringField(fields, "share_commitment"),
                    custodian.ShareCommitment,
                    StringComparison.Ordinal))
            {
                return false;
            }

            if (!ProductionValues.TryStrictIntFromValue(Field(fields, "era"), out var era) || era < 1)
            {
                return false;
            }

            if (!ProductionValues.TryStrictIntFromValue(Field(fields, "counter"), out var counter) || counter < 1)
            {
                return false;
            }

            return ProductionCommon.VerifySignedStatement(
                record,
                custodian.Public,
                era,
                ProductionCommon.ProductionSuite);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Builds and signs a burst receipt for a custodian.</summary>
    public static CanonValue MakeBurstReceipt(
        Custodian? custodian,
        HybridKeyPair? keypair,
        long era,
        long lastCounter,
        string? reason)
    {
        CheckPair(custodian, keypair);
        if (era < 1)
        {
            throw new SurfacingException("era must be an integer >= 1");
        }

        if (lastCounter < 0)
        {
            throw new SurfacingException("last_counter must be an integer >= 0");
        }

        if (!ProductionValues.ValidReason(reason, MaxReasonLen))
        {
            throw new SurfacingException("reason must be a non-empty bounded string");
        }

        var payload = CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("type", CanonValue.String(BurstType)),
            ("custodian_id", CanonValue.String(custodian!.CustodianId)),
            ("domain", CanonValue.String(custodian.Domain)),
            ("share_commitment", CanonValue.String(custodian.ShareCommitment)),
            ("era", CanonValue.Int(era)),
            ("last_counter", CanonValue.Int(lastCounter)),
            ("reason", CanonValue.String(reason!)));
        return Sign(keypair!, payload, era);
    }

    /// <summary>Verifies a burst receipt, failing closed.</summary>
    public static bool VerifyBurstReceipt(
        CanonValue? receipt,
        Custodian? custodian,
        long? expectedEra = null)
    {
        try
        {
            if (custodian is null || receipt is null || receipt.Kind != CanonKind.Object)
            {
                return false;
            }

            if (!receipt.ObjectValue.TryGetValue("payload", out var payload) ||
                payload.Kind != CanonKind.Object)
            {
                return false;
            }

            var fields = payload.ObjectValue;
            if (fields.Count != BurstKeys.Count || !fields.Keys.All(BurstKeys.Contains))
            {
                return false;
            }

            if (!ProductionValues.TryStrictIntFromValue(Field(fields, "era"), out var era) || era < 1)
            {
                return false;
            }

            if (expectedEra is { } expected && expected != era)
            {
                return false;
            }

            if (!ProductionCommon.VerifySignedStatement(
                    receipt,
                    custodian.Public,
                    era,
                    ProductionCommon.ProductionSuite))
            {
                return false;
            }

            if (!string.Equals(StringField(fields, "schema"), Schema, StringComparison.Ordinal) ||
                !string.Equals(StringField(fields, "type"), BurstType, StringComparison.Ordinal))
            {
                return false;
            }

            if (!string.Equals(
                    StringField(fields, "custodian_id"),
                    custodian.CustodianId,
                    StringComparison.Ordinal) ||
                !string.Equals(StringField(fields, "domain"), custodian.Domain, StringComparison.Ordinal) ||
                !string.Equals(
                    StringField(fields, "share_commitment"),
                    custodian.ShareCommitment,
                    StringComparison.Ordinal))
            {
                return false;
            }

            if (!ProductionValues.ValidReason(StringField(fields, "reason"), MaxReasonLen))
            {
                return false;
            }

            return ProductionValues.TryStrictIntFromValue(Field(fields, "last_counter"), out var lastCounter) &&
                lastCounter >= 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static void RequireToken(string? value, string name)
    {
        if (!ProductionValues.IsToken(value))
        {
            throw new SurfacingException($"{name} must be a token of 1-64 safe characters");
        }
    }

    internal static void RequireHex64(string? value, string name)
    {
        if (!ProductionValues.IsHex64(value))
        {
            throw new SurfacingException($"{name} must be 64 lowercase hex characters");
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

    private static void CheckPair(Custodian? custodian, HybridKeyPair? keypair)
    {
        if (custodian is null)
        {
            throw new SurfacingException("custodian must be a registered Custodian");
        }

        if (keypair is null || !SamePublic(keypair.Public, custodian.Public))
        {
            throw new SurfacingException("keypair does not match custodian public key");
        }
    }

    private static CanonValue Sign(HybridKeyPair keypair, CanonValue payload, long era)
    {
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
            throw new SurfacingException(ex.Message);
        }
    }

    private static CanonValue? Field(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) ? value : null;

    private static string? StringField(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var value) && value.Kind == CanonKind.String
            ? value.StringValue
            : null;
}