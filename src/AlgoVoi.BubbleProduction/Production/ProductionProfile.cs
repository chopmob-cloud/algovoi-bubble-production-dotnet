using System.Text;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised for malformed configuration or an unready production profile.</summary>
public sealed class ProductionPolicyException : Exception
{
    public ProductionPolicyException(string message) : base(message)
    {
    }
}

/// <summary>The <c>k</c>/<c>n</c>/<c>min_domains</c> threshold block.</summary>
public sealed record ProfileThreshold(long K, long N, long MinDomains);

/// <summary>A declared provider entry.</summary>
public sealed record ProfileProvider(
    string Id,
    string Kind,
    bool SandboxOnly,
    bool InProcess,
    bool Hardware,
    string? HardwareVerifier);

/// <summary>Broker configuration block.</summary>
public sealed record ProfileBrokerConfig(
    string Endpoint,
    string Transport,
    string Authentication,
    IReadOnlyList<string> CallerAllowlist,
    string PinnedKeyFingerprint,
    string Host,
    long EnvelopesHeld,
    long UnlockFactorsHeld)
{
    /// <summary>Parses a broker mapping.</summary>
    public static ProfileBrokerConfig FromMapping(CanonValue value) =>
        ProductionProfileParser.ParseBroker(value);

    /// <summary>Parses a broker JSON value, refusing non-mappings.</summary>
    public static ProfileBrokerConfig FromValue(CanonValue value) =>
        ProductionProfileParser.ParseBroker(value);
}

/// <summary>Audit configuration block.</summary>
public sealed record ProfileAuditConfig(
    string Sink,
    bool Reachable,
    bool AppendOnly,
    bool Signed);

/// <summary>Anchor configuration block.</summary>
public sealed record ProfileAnchorConfig(
    string Endpoint,
    string Host,
    bool Reachable,
    bool IndependentHost,
    string KeyId);

/// <summary>A private file declaration.</summary>
public sealed record ProfilePrivateFile(
    string Path,
    string Mode,
    bool PrivateMaterial);

/// <summary>Deployment configuration block.</summary>
public sealed record ProfileDeploymentConfig(
    string Mode,
    string Platform,
    string ProjectRoot)
{
    /// <summary>Parses a deployment mapping.</summary>
    public static ProfileDeploymentConfig FromMapping(CanonValue value) =>
        ProductionProfileParser.ParseDeployment(value);

    /// <summary>Parses a deployment JSON value, refusing non-mappings.</summary>
    public static ProfileDeploymentConfig FromValue(CanonValue value) =>
        ProductionProfileParser.ParseDeployment(value);
}

/// <summary>The parsed production deployment profile.</summary>
public sealed record ProductionProfile(
    string Schema,
    long Version,
    ProfileThreshold Threshold,
    IReadOnlyList<ProfileProvider> Providers,
    ProfileBrokerConfig Broker,
    ProfileAuditConfig Audit,
    ProfileAnchorConfig Anchor,
    IReadOnlyList<ProfilePrivateFile> Files,
    ProfileDeploymentConfig Deployment,
    IReadOnlyList<string> OptionalControls)
{
    /// <summary>Parses and validates a profile mapping.</summary>
    public static ProductionProfile FromMapping(CanonValue value) =>
        ProductionProfileParser.ParseProfile(value);

    /// <summary>Parses and validates a profile JSON value, refusing non-mappings.</summary>
    public static ProductionProfile FromValue(CanonValue value) =>
        ProductionProfileParser.ParseProfile(value);
}

/// <summary>Share envelope declaration.</summary>
public sealed record ProfileEnvelope(
    long Version,
    string Kdf,
    long KdfFloor,
    long KdfCeiling,
    string Salt,
    string Nonce);

/// <summary>One topology share entry.</summary>
public sealed record ProfileShare(
    string ShareId,
    string CustodianId,
    string Domain,
    string Host,
    string Provider,
    string UnlockFactorId,
    ProfileEnvelope Envelope);

/// <summary>The parsed share topology.</summary>
public sealed record Topology(
    string Schema,
    long Version,
    IReadOnlyList<KeyValuePair<string, string>> DomainAliases,
    IReadOnlyList<ProfileShare> Shares)
{
    /// <summary>Parses and validates a topology mapping.</summary>
    public static Topology FromMapping(CanonValue value) =>
        ProductionProfileParser.ParseTopology(value);

    /// <summary>Parses and validates a topology JSON value, refusing non-mappings.</summary>
    public static Topology FromValue(CanonValue value) =>
        ProductionProfileParser.ParseTopology(value);
}

/// <summary>Validation report.</summary>
public sealed class ProductionReport
{
    /// <summary>Creates a validation report.</summary>
    public ProductionReport(bool ok, IReadOnlyList<string> refusals)
    {
        Ok = ok;
        Refusals = refusals;
    }

    /// <summary>True only when no refusal was recorded.</summary>
    public bool Ok { get; }

    /// <summary>Sorted refusal tokens.</summary>
    public IReadOnlyList<string> Refusals { get; }

    /// <summary>Returns the fixture-compatible mapping shape.</summary>
    public CanonValue ToDict() => CanonValue.Object(
        ("ok", CanonValue.Bool(Ok)),
        ("refusals", CanonValue.Array(Refusals.Select(CanonValue.String))));
}

internal static class ProductionProfileParser
{
    public const string ProfileSchema = "bubble-production-profile-v1";
    public const string TopologySchema = "bubble-production-topology-v1";
    public const long SupportedVersion = 1;
    public const int MaxItems = 64;
    public const int MaxTokenLength = 64;
    public const int MaxPathLength = 512;
    public const int MaxEndpointLength = 512;
    public const long MaxKdfParam = 10_000_000;
    public const int MaxOptionalControls = 16;
    public const string ProductionMode = "production";
    public const string DiagnosticMode = "read_only_diagnostic";
    public const string PrivateFileMode0400 = "0400";
    public const string PrivateFileMode0600 = "0600";

    private static readonly string[] ProfileKeys =
    [
        "schema",
        "version",
        "threshold",
        "providers",
        "broker",
        "audit",
        "anchor",
        "files",
        "deployment",
        "optional_controls",
    ];

    private static readonly string[] ThresholdKeys = ["k", "n", "min_domains"];

    private static readonly string[] ProviderKeys =
    [
        "id",
        "kind",
        "sandbox_only",
        "in_process",
        "hardware",
        "hardware_verifier",
    ];

    private static readonly string[] BrokerKeys =
    [
        "endpoint",
        "transport",
        "authentication",
        "caller_allowlist",
        "pinned_key_fingerprint",
        "host",
        "envelopes_held",
        "unlock_factors_held",
    ];

    private static readonly string[] AuditKeys = ["sink", "reachable", "append_only", "signed"];

    private static readonly string[] AnchorKeys =
    [
        "endpoint",
        "host",
        "reachable",
        "independent_host",
        "key_id",
    ];

    private static readonly string[] FileKeys = ["path", "mode", "private_material"];

    private static readonly string[] DeploymentKeys = ["mode", "platform", "project_root"];

    private static readonly string[] TopologyKeys = ["schema", "version", "domain_aliases", "shares"];

    private static readonly string[] ShareKeys =
    [
        "share_id",
        "custodian_id",
        "domain",
        "host",
        "provider",
        "unlock_factor_id",
        "envelope",
    ];

    private static readonly string[] EnvelopeKeys =
    [
        "version",
        "kdf",
        "kdf_floor",
        "kdf_ceiling",
        "salt",
        "nonce",
    ];

    public static ProductionProfile ParseProfile(CanonValue value)
    {
        var raw = Mapping(value, ProfileKeys, "profile");
        if (!IsString(Field(raw, "schema"), out var schema) || schema != ProfileSchema)
        {
            throw new ProductionPolicyException("profile schema is not supported");
        }

        var version = CheckVersion(Field(raw, "version"), "profile");
        var threshold = ParseThreshold(Field(raw, "threshold"));
        var providers = ParseProviders(Field(raw, "providers"));
        var broker = ParseBroker(Field(raw, "broker"));
        var audit = ParseAudit(Field(raw, "audit"));
        var anchor = ParseAnchor(Field(raw, "anchor"));
        var files = ParseFiles(Field(raw, "files"));
        var deployment = ParseDeployment(Field(raw, "deployment"));
        var optionsValue = Field(raw, "optional_controls");
        if (optionsValue.Kind != CanonKind.Array)
        {
            throw new ProductionPolicyException("optional_controls must be a bounded list");
        }

        var optionsRaw = optionsValue.ArrayValue;
        if (optionsRaw.Count > MaxOptionalControls)
        {
            throw new ProductionPolicyException("optional_controls must be a bounded list");
        }

        var optionalControls = new List<string>(optionsRaw.Count);
        foreach (var item in optionsRaw)
        {
            optionalControls.Add(TokenOf(item, "optional_control"));
        }

        if (optionalControls.Distinct(StringComparer.Ordinal).Count() != optionalControls.Count)
        {
            throw new ProductionPolicyException("optional_controls must be unique");
        }

        return new ProductionProfile(
            ProfileSchema,
            version,
            threshold,
            providers,
            broker,
            audit,
            anchor,
            files,
            deployment,
            optionalControls);
    }

    public static Topology ParseTopology(CanonValue value)
    {
        var raw = Mapping(value, TopologyKeys, "topology");
        if (!IsString(Field(raw, "schema"), out var schema) || schema != TopologySchema)
        {
            throw new ProductionPolicyException("topology schema is not supported");
        }

        var version = CheckVersion(Field(raw, "version"), "topology");
        var aliasesValue = Field(raw, "domain_aliases");
        if (aliasesValue.Kind != CanonKind.Object)
        {
            throw new ProductionPolicyException("domain_aliases must be a bounded mapping");
        }

        var aliasesRaw = aliasesValue.ObjectValue;
        if (aliasesRaw.Count > MaxItems)
        {
            throw new ProductionPolicyException("domain_aliases must be a bounded mapping");
        }

        var aliases = new List<KeyValuePair<string, string>>(aliasesRaw.Count);
        foreach (var pair in aliasesRaw)
        {
            var aliasToken = TokenOf(CanonValue.String(pair.Key), "domain_alias");
            var targetToken = TokenOf(pair.Value, "domain_alias_target");
            aliases.Add(new KeyValuePair<string, string>(aliasToken, targetToken));
        }

        var sharesValue = Field(raw, "shares");
        if (sharesValue.Kind != CanonKind.Array)
        {
            throw new ProductionPolicyException("shares must be a non-empty bounded list");
        }

        var sharesRaw = sharesValue.ArrayValue;
        if (sharesRaw.Count == 0 || sharesRaw.Count > MaxItems)
        {
            throw new ProductionPolicyException("shares must be a non-empty bounded list");
        }

        var shares = new List<ProfileShare>(sharesRaw.Count);
        foreach (var item in sharesRaw)
        {
            shares.Add(ParseShare(item));
        }

        EnsureUnique(shares, share => share.ShareId, "share_id");
        EnsureUnique(shares, share => share.CustodianId, "custodian_id");
        EnsureUnique(shares, share => share.UnlockFactorId, "unlock_factor_id");
        return new Topology(TopologySchema, version, aliases, shares);
    }

    public static ProfileBrokerConfig ParseBroker(CanonValue value)
    {
        var raw = Mapping(value, BrokerKeys, "broker");
        var endpoint = TextOf(Field(raw, "endpoint"), "broker.endpoint", allowEmpty: true);
        var transport = TokenOf(Field(raw, "transport"), "broker.transport");
        var authentication = TokenOf(Field(raw, "authentication"), "broker.authentication");
        var allowlistValue = Field(raw, "caller_allowlist");
        if (allowlistValue.Kind != CanonKind.Array)
        {
            throw new ProductionPolicyException("broker.caller_allowlist must be a bounded list");
        }

        var allowlist = allowlistValue.ArrayValue;
        if (allowlist.Count > MaxItems)
        {
            throw new ProductionPolicyException("broker.caller_allowlist must be a bounded list");
        }

        var callers = new List<string>(allowlist.Count);
        foreach (var item in allowlist)
        {
            callers.Add(TokenOf(item, "broker.caller"));
        }

        if (!IsString(Field(raw, "pinned_key_fingerprint"), out var fingerprint) ||
            CodePointCount(fingerprint) > 128)
        {
            throw new ProductionPolicyException("broker.pinned_key_fingerprint must be a string");
        }

        var host = TokenOf(Field(raw, "host"), "broker.host");
        var envelopesHeld = IntOf(Field(raw, "envelopes_held"), "broker.envelopes_held", 0, MaxItems);
        var unlockHeld = IntOf(
            Field(raw, "unlock_factors_held"),
            "broker.unlock_factors_held",
            0,
            MaxItems);
        return new ProfileBrokerConfig(
            endpoint,
            transport,
            authentication,
            callers,
            fingerprint,
            host,
            envelopesHeld,
            unlockHeld);
    }

    public static ProfileDeploymentConfig ParseDeployment(CanonValue value)
    {
        var raw = Mapping(value, DeploymentKeys, "deployment");
        if (!IsString(Field(raw, "mode"), out var mode) ||
            (mode != ProductionMode && mode != DiagnosticMode))
        {
            throw new ProductionPolicyException("deployment.mode is not supported");
        }

        var platform = TokenOf(Field(raw, "platform"), "deployment.platform");
        var projectRoot = PathOf(Field(raw, "project_root"), "deployment.project_root");
        return new ProfileDeploymentConfig(mode, platform, projectRoot);
    }

    private static ProductionPolicyException MappingError(
        IReadOnlyDictionary<string, CanonValue> map,
        string[] keys,
        string name)
    {
        var missing = keys
            .Where(key => !map.ContainsKey(key))
            .OrderBy(key => key, StringComparer.Ordinal)
            .ToArray();
        var unknown = map.Keys
            .Where(key => !keys.Contains(key, StringComparer.Ordinal))
            .OrderBy(key => key, StringComparer.Ordinal)
            .ToArray();
        return new ProductionPolicyException(
            $"{name} must have exactly the allowed fields; missing={string.Join(",", missing)} unknown={string.Join(",", unknown)}");
    }

    private static IReadOnlyDictionary<string, CanonValue> Mapping(
        CanonValue value,
        string[] keys,
        string name)
    {
        if (value.Kind != CanonKind.Object)
        {
            throw new ProductionPolicyException($"{name} must be a mapping");
        }

        var map = value.ObjectValue;
        var exact = map.Count == keys.Length && keys.All(map.ContainsKey);
        if (!exact)
        {
            throw MappingError(map, keys, name);
        }

        return map;
    }

    private static CanonValue Field(IReadOnlyDictionary<string, CanonValue> map, string key) =>
        map.TryGetValue(key, out var value) ? value : CanonValue.Null;

    private static bool IsString(CanonValue value, out string text)
    {
        if (value.Kind == CanonKind.String)
        {
            text = value.StringValue;
            return true;
        }

        text = string.Empty;
        return false;
    }

    private static long CheckVersion(CanonValue value, string name)
    {
        if (!TryStrictInt(value, out var number) || number != SupportedVersion)
        {
            throw new ProductionPolicyException($"{name} version must be {SupportedVersion}");
        }

        return SupportedVersion;
    }

    private static long IntOf(CanonValue value, string name, long minimum, long? maximum = null)
    {
        if (!TryStrictInt(value, out var number) ||
            number < minimum ||
            (maximum.HasValue && number > maximum.Value))
        {
            throw new ProductionPolicyException($"{name} is outside its integer bounds");
        }

        return number;
    }

    private static bool TryStrictInt(CanonValue value, out long number)
    {
        switch (value.Kind)
        {
            case CanonKind.Int:
                number = value.IntValue;
                return true;
            case CanonKind.BigInt:
                try
                {
                    number = checked((long)value.BigIntValue);
                    return true;
                }
                catch (OverflowException)
                {
                    number = 0;
                    return false;
                }

            default:
                number = 0;
                return false;
        }
    }

    private static bool BoolOf(CanonValue value, string name)
    {
        if (value.Kind != CanonKind.Bool)
        {
            throw new ProductionPolicyException($"{name} must be a boolean");
        }

        return value.BoolValue;
    }

    private static string TokenOf(CanonValue value, string name)
    {
        if (!IsString(value, out var text) || !ValidToken(text))
        {
            throw new ProductionPolicyException($"{name} must be a safe token of bounded length");
        }

        return text;
    }

    private static bool ValidToken(string text)
    {
        if (text.Length == 0 || CodePointCount(text) > MaxTokenLength)
        {
            return false;
        }

        if (!IsAsciiAlphanumeric(text[0]))
        {
            return false;
        }

        for (var i = 1; i < text.Length; i++)
        {
            var c = text[i];
            if (!IsAsciiAlphanumeric(c) && c != '.' && c != '_' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static string TextOf(CanonValue value, string name, bool allowEmpty)
    {
        if (!IsString(value, out var text) || CodePointCount(text) > MaxEndpointLength)
        {
            throw new ProductionPolicyException($"{name} must be a bounded string");
        }

        if (!EndpointValid(text))
        {
            throw new ProductionPolicyException($"{name} contains control characters or whitespace");
        }

        if (!allowEmpty && text.Length == 0)
        {
            throw new ProductionPolicyException($"{name} must not be empty");
        }

        return text;
    }

    private static bool EndpointValid(string text)
    {
        foreach (var c in text)
        {
            if (char.IsWhiteSpace(c) || c <= '\u001f' || c == '\u007f')
            {
                return false;
            }
        }

        return true;
    }

    private static string PathOf(CanonValue value, string name)
    {
        ProductionPolicyException Invalid() =>
            new($"{name} must be a normalized absolute path");
        if (!IsString(value, out var text))
        {
            throw Invalid();
        }

        if (text.Length == 0 ||
            CodePointCount(text) > MaxPathLength ||
            text.Length < 2 ||
            text[0] != '/' ||
            text.Contains("//", StringComparison.Ordinal))
        {
            throw Invalid();
        }

        foreach (var c in text)
        {
            if (!IsAsciiAlphanumeric(c) && c != '.' && c != '_' && c != '-' && c != '/')
            {
                throw Invalid();
            }
        }

        var parts = text.Split('/');
        if (parts.Length <= 1)
        {
            throw Invalid();
        }

        for (var i = 1; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length == 0 || part == "." || part == "..")
            {
                throw Invalid();
            }
        }

        return text;
    }

    private static int CodePointCount(string text)
    {
        var count = 0;
        foreach (var _ in text.EnumerateRunes())
        {
            count++;
        }

        return count;
    }

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');

    private static bool HexExact(string text, int length)
    {
        if (text.Length != length)
        {
            return false;
        }

        foreach (var c in text)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static ProfileThreshold ParseThreshold(CanonValue value)
    {
        var raw = Mapping(value, ThresholdKeys, "threshold");
        var k = IntOf(Field(raw, "k"), "threshold.k", 1, MaxItems);
        var n = IntOf(Field(raw, "n"), "threshold.n", 1, MaxItems);
        var minDomains = IntOf(
            Field(raw, "min_domains"),
            "threshold.min_domains",
            1,
            MaxItems);
        if (k > n)
        {
            throw new ProductionPolicyException("threshold.k must not exceed threshold.n");
        }

        return new ProfileThreshold(k, n, minDomains);
    }

    private static List<ProfileProvider> ParseProviders(CanonValue value)
    {
        if (value.Kind != CanonKind.Array)
        {
            throw new ProductionPolicyException("providers must be a non-empty bounded list");
        }

        var list = value.ArrayValue;
        if (list.Count == 0 || list.Count > MaxItems)
        {
            throw new ProductionPolicyException("providers must be a non-empty bounded list");
        }

        var providers = new List<ProfileProvider>(list.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in list)
        {
            var raw = Mapping(item, ProviderKeys, "provider");
            var id = TokenOf(Field(raw, "id"), "provider.id");
            if (!seen.Add(id))
            {
                throw new ProductionPolicyException($"duplicate provider id: {id}");
            }

            var kind = TokenOf(Field(raw, "kind"), "provider.kind");
            var sandboxOnly = BoolOf(Field(raw, "sandbox_only"), "provider.sandbox_only");
            var inProcess = BoolOf(Field(raw, "in_process"), "provider.in_process");
            var hardware = BoolOf(Field(raw, "hardware"), "provider.hardware");
            var verifierValue = Field(raw, "hardware_verifier");
            string? verifier = null;
            if (verifierValue.Kind != CanonKind.Null)
            {
                verifier = TokenOf(verifierValue, "provider.hardware_verifier");
                if (!hardware)
                {
                    throw new ProductionPolicyException(
                        "provider.hardware_verifier requires hardware=true");
                }
            }

            providers.Add(new ProfileProvider(
                id,
                kind,
                sandboxOnly,
                inProcess,
                hardware,
                verifier));
        }

        return providers;
    }

    private static ProfileAuditConfig ParseAudit(CanonValue value)
    {
        var raw = Mapping(value, AuditKeys, "audit");
        var sink = TextOf(Field(raw, "sink"), "audit.sink", allowEmpty: true);
        return new ProfileAuditConfig(
            sink,
            BoolOf(Field(raw, "reachable"), "audit.reachable"),
            BoolOf(Field(raw, "append_only"), "audit.append_only"),
            BoolOf(Field(raw, "signed"), "audit.signed"));
    }

    private static ProfileAnchorConfig ParseAnchor(CanonValue value)
    {
        var raw = Mapping(value, AnchorKeys, "anchor");
        var endpoint = TextOf(Field(raw, "endpoint"), "anchor.endpoint", allowEmpty: true);
        var keyIdValue = Field(raw, "key_id");
        if (keyIdValue.Kind != CanonKind.String)
        {
            throw new ProductionPolicyException("anchor.key_id must be a bounded string");
        }

        var keyId = keyIdValue.StringValue;
        if (CodePointCount(keyId) > MaxTokenLength)
        {
            throw new ProductionPolicyException("anchor.key_id must be a bounded string");
        }

        if (keyId.Length > 0 && !ValidToken(keyId))
        {
            throw new ProductionPolicyException("anchor.key_id must be a safe token");
        }

        return new ProfileAnchorConfig(
            endpoint,
            TokenOf(Field(raw, "host"), "anchor.host"),
            BoolOf(Field(raw, "reachable"), "anchor.reachable"),
            BoolOf(Field(raw, "independent_host"), "anchor.independent_host"),
            keyId);
    }

    private static List<ProfilePrivateFile> ParseFiles(CanonValue value)
    {
        if (value.Kind != CanonKind.Array)
        {
            throw new ProductionPolicyException("files must be a bounded list");
        }

        var list = value.ArrayValue;
        if (list.Count > MaxItems)
        {
            throw new ProductionPolicyException("files must be a bounded list");
        }

        var files = new List<ProfilePrivateFile>(list.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in list)
        {
            var raw = Mapping(item, FileKeys, "file");
            var path = PathOf(Field(raw, "path"), "file.path");
            if (!seen.Add(path))
            {
                throw new ProductionPolicyException($"duplicate file path: {path}");
            }

            if (!IsString(Field(raw, "mode"), out var mode) ||
                mode.Length != 4 ||
                mode.Any(c => c < '0' || c > '7'))
            {
                throw new ProductionPolicyException("file.mode must be four octal digits");
            }

            var privateMaterial = BoolOf(Field(raw, "private_material"), "file.private_material");
            files.Add(new ProfilePrivateFile(path, mode, privateMaterial));
        }

        return files;
    }

    private static ProfileShare ParseShare(CanonValue value)
    {
        var raw = Mapping(value, ShareKeys, "share");
        var envRaw = Mapping(Field(raw, "envelope"), EnvelopeKeys, "envelope");
        var version = IntOf(Field(envRaw, "version"), "envelope.version", 1, 1000);
        if (!IsString(Field(envRaw, "kdf"), out var kdf) || kdf != "argon2id")
        {
            throw new ProductionPolicyException("envelope.kdf is not supported");
        }

        var kdfFloor = IntOf(
            Field(envRaw, "kdf_floor"),
            "envelope.kdf_floor",
            1,
            MaxKdfParam);
        var kdfCeiling = IntOf(
            Field(envRaw, "kdf_ceiling"),
            "envelope.kdf_ceiling",
            1,
            MaxKdfParam);
        if (kdfFloor > kdfCeiling)
        {
            throw new ProductionPolicyException("envelope.kdf_floor must not exceed kdf_ceiling");
        }

        if (!IsString(Field(envRaw, "salt"), out var salt) || !HexExact(salt, 64))
        {
            throw new ProductionPolicyException("envelope.salt must be 32-byte lowercase hex");
        }

        if (!IsString(Field(envRaw, "nonce"), out var nonce) || !HexExact(nonce, 24))
        {
            throw new ProductionPolicyException("envelope.nonce must be 12-byte lowercase hex");
        }

        return new ProfileShare(
            TokenOf(Field(raw, "share_id"), "share_id"),
            TokenOf(Field(raw, "custodian_id"), "custodian_id"),
            TokenOf(Field(raw, "domain"), "domain"),
            TokenOf(Field(raw, "host"), "host"),
            TokenOf(Field(raw, "provider"), "provider"),
            TokenOf(Field(raw, "unlock_factor_id"), "unlock_factor_id"),
            new ProfileEnvelope(version, kdf, kdfFloor, kdfCeiling, salt, nonce));
    }

    private static void EnsureUnique(
        IEnumerable<ProfileShare> shares,
        Func<ProfileShare, string> selector,
        string fieldName)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var share in shares)
        {
            if (!seen.Add(selector(share)))
            {
                throw new ProductionPolicyException($"duplicate {fieldName}");
            }
        }
    }
}

/// <summary>Validates production profiles and share topologies.</summary>
public static class ProductionProfileValidator
{
    private static readonly string[] Transports = ["unix", "tls"];
    private static readonly string[] PrivateFileModes =
        [ProductionProfileParser.PrivateFileMode0400, ProductionProfileParser.PrivateFileMode0600];

    /// <summary>
    /// Validates a parsed profile against a parsed topology and optional
    /// broker/deployment overrides.
    /// </summary>
    public static ProductionReport Validate(
        ProductionProfile profile,
        Topology topology,
        ProfileBrokerConfig? broker = null,
        ProfileDeploymentConfig? deployment = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(topology);
        var parsedBroker = broker ?? profile.Broker;
        var parsedDeployment = deployment ?? profile.Deployment;
        var refusals = new SortedSet<string>(StringComparer.Ordinal);
        var threshold = profile.Threshold;
        if (threshold.MinDomains < threshold.K)
        {
            refusals.Add("min_domains_below_threshold");
        }

        if (threshold.MinDomains > threshold.N)
        {
            refusals.Add("min_domains_above_n");
        }

        ValidateProviders(profile, refusals);
        ValidateBroker(parsedBroker, threshold, refusals);
        ValidateAuditAnchor(profile, refusals);
        ValidateTopology(profile, topology, parsedBroker, parsedDeployment, refusals);
        if (parsedDeployment.Mode == ProductionProfileParser.DiagnosticMode)
        {
            refusals.Add("diagnostic_only");
        }

        if (parsedDeployment.Platform != "linux")
        {
            refusals.Add("unsupported_platform");
        }

        return new ProductionReport(refusals.Count == 0, refusals.ToList());
    }

    /// <summary>
    /// Validates raw profile and topology JSON values with optional broker and
    /// deployment overrides, coercing mappings exactly like the references.
    /// </summary>
    public static ProductionReport ValidateValues(
        CanonValue profile,
        CanonValue topology,
        CanonValue? broker = null,
        CanonValue? deployment = null)
    {
        var parsedProfile = ProductionProfile.FromValue(profile);
        var parsedTopology = Topology.FromValue(topology);
        var parsedBroker = broker is null
            ? parsedProfile.Broker
            : ProfileBrokerConfig.FromValue(broker);
        var parsedDeployment = deployment is null
            ? parsedProfile.Deployment
            : ProfileDeploymentConfig.FromValue(deployment);
        return Validate(parsedProfile, parsedTopology, parsedBroker, parsedDeployment);
    }

    /// <summary>Refuses unless the parsed profile validates.</summary>
    public static void AssertReady(
        ProductionProfile profile,
        Topology topology,
        ProfileBrokerConfig? broker = null,
        ProfileDeploymentConfig? deployment = null)
    {
        var report = Validate(profile, topology, broker, deployment);
        if (!report.Ok)
        {
            throw new ProductionPolicyException(
                "production profile refused: " + string.Join(", ", report.Refusals));
        }
    }

    /// <summary>Refuses unless the raw profile values validate.</summary>
    public static void AssertReadyValues(
        CanonValue profile,
        CanonValue topology,
        CanonValue? broker = null,
        CanonValue? deployment = null)
    {
        var report = ValidateValues(profile, topology, broker, deployment);
        if (!report.Ok)
        {
            throw new ProductionPolicyException(
                "production profile refused: " + string.Join(", ", report.Refusals));
        }
    }

    private static void ValidateProviders(
        ProductionProfile profile,
        SortedSet<string> refusals)
    {
        HashSet<string> localNames = new(StringComparer.Ordinal)
        {
            "local_broker_client",
            "localbrokerclient",
            "local_broker",
            "localbroker",
        };
        foreach (var provider in profile.Providers)
        {
            var normalizedKind = provider.Kind.ToLowerInvariant().Replace('-', '_');
            var normalizedId = provider.Id.ToLowerInvariant().Replace('-', '_');
            if (provider.SandboxOnly || normalizedKind.Contains("sandbox", StringComparison.Ordinal))
            {
                refusals.Add($"sandbox_provider:{provider.Id}");
            }

            if (localNames.Contains(normalizedKind) || localNames.Contains(normalizedId))
            {
                refusals.Add($"local_broker_client:{provider.Id}");
            }

            if (provider.InProcess)
            {
                refusals.Add($"in_process_provider:{provider.Id}");
            }

            if (provider.Hardware)
            {
                if (provider.HardwareVerifier is null)
                {
                    refusals.Add($"hardware_without_verifier:{provider.Id}");
                }
                else if (provider.HardwareVerifier == provider.Id)
                {
                    refusals.Add($"hardware_verifier_not_independent:{provider.Id}");
                }
            }
        }
    }

    private static bool AuthAllowed(string transport, string authentication)
    {
        return transport switch
        {
            "unix" => authentication is "peer_credentials" or "signed_request",
            "tls" => authentication is "mtls" or "signed_request",
            _ => false,
        };
    }

    private static void ValidateBroker(
        ProfileBrokerConfig broker,
        ProfileThreshold threshold,
        SortedSet<string> refusals)
    {
        if (broker.Endpoint.Length == 0)
        {
            refusals.Add("broker_endpoint_missing");
        }

        if (!Transports.Contains(broker.Transport, StringComparer.Ordinal))
        {
            refusals.Add("unsupported_transport");
        }
        else
        {
            var prefix = broker.Transport == "unix" ? "unix://" : "tls://";
            var rest = broker.Endpoint.StartsWith(prefix, StringComparison.Ordinal)
                ? broker.Endpoint[prefix.Length..]
                : string.Empty;
            if (!broker.Endpoint.StartsWith(prefix, StringComparison.Ordinal) ||
                broker.Endpoint.Length <= prefix.Length)
            {
                refusals.Add("broker_endpoint_transport_mismatch");
            }
            else if (broker.Transport == "unix" && !rest.StartsWith('/'))
            {
                refusals.Add("broker_endpoint_invalid");
            }
            else if (broker.Transport == "tls" && rest.Trim('/').Length == 0)
            {
                refusals.Add("broker_endpoint_invalid");
            }

            if (!AuthAllowed(broker.Transport, broker.Authentication))
            {
                refusals.Add("broker_unauthenticated");
            }
        }

        if (broker.CallerAllowlist.Count == 0)
        {
            refusals.Add("empty_caller_allowlist");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var caller in broker.CallerAllowlist)
        {
            if (!seen.Add(caller))
            {
                refusals.Add($"duplicate_caller:{caller}");
            }
        }

        if (!HexExact64(broker.PinnedKeyFingerprint))
        {
            refusals.Add("unpinned_broker_key");
        }

        if (broker.EnvelopesHeld >= threshold.K)
        {
            refusals.Add($"broker_holds_k_envelopes:{broker.EnvelopesHeld}");
        }

        if (broker.UnlockFactorsHeld >= threshold.K)
        {
            refusals.Add($"broker_holds_k_unlock_factors:{broker.UnlockFactorsHeld}");
        }
    }

    private static bool HexExact64(string text)
    {
        if (text.Length != 64)
        {
            return false;
        }

        foreach (var c in text)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static void ValidateAuditAnchor(ProductionProfile profile, SortedSet<string> refusals)
    {
        var audit = profile.Audit;
        if (audit.Sink.Length == 0)
        {
            refusals.Add("audit_sink_missing");
        }
        else if (!(audit.Sink.StartsWith("https://", StringComparison.Ordinal) ||
                   audit.Sink.StartsWith("tls://", StringComparison.Ordinal) ||
                   audit.Sink.StartsWith("unix://", StringComparison.Ordinal)))
        {
            refusals.Add("audit_sink_insecure");
        }
        else if (!SecureEndpointValid(audit.Sink, ["https", "tls", "unix"]))
        {
            refusals.Add("audit_sink_invalid");
        }

        if (!audit.Reachable)
        {
            refusals.Add("audit_unreachable");
        }

        if (!audit.AppendOnly)
        {
            refusals.Add("audit_not_append_only");
        }

        if (!audit.Signed)
        {
            refusals.Add("audit_not_signed");
        }

        var anchor = profile.Anchor;
        if (anchor.Endpoint.Length == 0)
        {
            refusals.Add("anchor_endpoint_missing");
        }
        else if (!(anchor.Endpoint.StartsWith("tls://", StringComparison.Ordinal) ||
                   anchor.Endpoint.StartsWith("https://", StringComparison.Ordinal)))
        {
            refusals.Add("anchor_endpoint_insecure");
        }
        else if (!SecureEndpointValid(anchor.Endpoint, ["tls", "https"]))
        {
            refusals.Add("anchor_endpoint_invalid");
        }

        if (!anchor.Reachable)
        {
            refusals.Add("anchor_unreachable");
        }

        if (!anchor.IndependentHost)
        {
            refusals.Add("anchor_not_independent");
        }

        if (anchor.KeyId.Length == 0)
        {
            refusals.Add("anchor_key_missing");
        }
    }

    private static bool SecureEndpointValid(string endpoint, string[] schemes)
    {
        var (scheme, netloc, path) = UrlSplit(endpoint);
        if (!schemes.Contains(scheme, StringComparer.Ordinal))
        {
            return false;
        }

        if (!NetlocBracketsValid(netloc))
        {
            return false;
        }

        if (scheme == "unix")
        {
            return netloc.Length == 0 &&
                path.StartsWith('/') &&
                path.EnumerateRunes().Count() > 1;
        }

        return netloc.Length > 0;
    }

    private static (string Scheme, string Netloc, string Path) UrlSplit(string value)
    {
        var rest = value;
        var scheme = string.Empty;
        var colon = rest.IndexOf(':');
        if (colon >= 0)
        {
            var candidate = rest[..colon];
            if (ValidSchemePrefix(candidate))
            {
                scheme = candidate.ToLowerInvariant();
                rest = rest[(colon + 1)..];
            }
        }

        var netloc = string.Empty;
        if (rest.StartsWith("//", StringComparison.Ordinal))
        {
            var after = rest[2..];
            var end = after.IndexOfAny(['/', '?', '#']);
            if (end < 0)
            {
                netloc = after;
                rest = string.Empty;
            }
            else
            {
                netloc = after[..end];
                rest = after[end..];
            }
        }

        var pathEnd = rest.IndexOfAny(['?', '#']);
        var path = pathEnd < 0 ? rest : rest[..pathEnd];
        return (scheme, netloc, path);
    }

    private static bool ValidSchemePrefix(string text)
    {
        if (text.Length == 0 || !char.IsAsciiLetter(text[0]))
        {
            return false;
        }

        for (var i = 1; i < text.Length; i++)
        {
            var c = text[i];
            if (!char.IsAsciiLetterOrDigit(c) && c != '+' && c != '.' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static bool NetlocBracketsValid(string netloc)
    {
        var at = netloc.LastIndexOf('@');
        var hostPort = at >= 0 ? netloc[(at + 1)..] : netloc;
        if (hostPort.StartsWith('['))
        {
            var rest = hostPort[1..];
            var close = rest.IndexOf(']');
            if (close < 0)
            {
                return false;
            }

            var inside = rest[..close];
            if (inside.Contains('[') || inside.Contains(']'))
            {
                return false;
            }

            var after = rest[(close + 1)..];
            return after.Length == 0 ||
                (after.StartsWith(':') &&
                 !after[1..].Contains('[') &&
                 !after[1..].Contains(']'));
        }

        return !hostPort.Contains('[') && !hostPort.Contains(']');
    }

    private static void ValidateTopology(
        ProductionProfile profile,
        Topology topology,
        ProfileBrokerConfig broker,
        ProfileDeploymentConfig deployment,
        SortedSet<string> refusals)
    {
        var threshold = profile.Threshold;
        if (topology.Shares.Count != threshold.N)
        {
            refusals.Add("share_count_mismatch");
        }

        var aliases = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in topology.DomainAliases)
        {
            aliases[pair.Key] = pair.Value;
        }

        foreach (var pair in aliases)
        {
            if (pair.Key == pair.Value)
            {
                refusals.Add($"self_domain_alias:{pair.Key}");
            }

            if (aliases.ContainsKey(pair.Value))
            {
                refusals.Add($"chained_domain_alias:{pair.Key}");
            }
        }

        var providerIds = new HashSet<string>(
            profile.Providers.Select(provider => provider.Id),
            StringComparer.Ordinal);
        var domainHosts = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var hostDomains = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var hostEnvelopes = new Dictionary<string, long>(StringComparer.Ordinal);
        var hostUnlocks = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var providerEnvelopes = new Dictionary<string, long>(StringComparer.Ordinal);
        var providerUnlocks = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var salts = new HashSet<string>(StringComparer.Ordinal);
        var nonces = new HashSet<string>(StringComparer.Ordinal);

        foreach (var share in topology.Shares)
        {
            if (!providerIds.Contains(share.Provider))
            {
                refusals.Add($"unknown_provider:{share.Provider}");
            }

            var canonical = aliases.TryGetValue(share.Domain, out var target)
                ? target
                : share.Domain;
            AddToSet(domainHosts, canonical, share.Host);
            AddToSet(hostDomains, share.Host, canonical);
            Increment(hostEnvelopes, share.Host);
            AddToSet(hostUnlocks, share.Host, share.UnlockFactorId);
            Increment(providerEnvelopes, share.Provider);
            AddToSet(providerUnlocks, share.Provider, share.UnlockFactorId);
            if (!salts.Add(share.Envelope.Salt))
            {
                refusals.Add($"duplicate_salt:{share.ShareId}");
            }

            if (!nonces.Add(share.Envelope.Nonce))
            {
                refusals.Add($"duplicate_nonce:{share.ShareId}");
            }
        }

        foreach (var pair in domainHosts)
        {
            if (pair.Value.Count > 1)
            {
                refusals.Add($"domain_spans_hosts:{pair.Key}");
            }
        }

        foreach (var pair in hostDomains)
        {
            if (pair.Value.Count > 1)
            {
                refusals.Add($"host_shared_between_domains:{pair.Key}");
            }
        }

        var needDomains = Math.Max(threshold.K, threshold.MinDomains);
        if (domainHosts.Count < needDomains)
        {
            refusals.Add($"insufficient_domains:{domainHosts.Count}<{needDomains}");
        }

        if (hostDomains.Count < needDomains)
        {
            refusals.Add($"insufficient_hosts:{hostDomains.Count}<{needDomains}");
        }

        foreach (var pair in hostEnvelopes)
        {
            if (pair.Value >= threshold.K)
            {
                refusals.Add($"host_holds_k_envelopes:{pair.Key}");
            }
        }

        foreach (var pair in hostUnlocks)
        {
            if (pair.Value.Count >= threshold.K)
            {
                refusals.Add($"host_holds_k_unlock_factors:{pair.Key}");
            }
        }

        foreach (var pair in providerEnvelopes)
        {
            if (pair.Value >= threshold.K)
            {
                refusals.Add($"provider_holds_k_envelopes:{pair.Key}");
            }
        }

        foreach (var pair in providerUnlocks)
        {
            if (pair.Value.Count >= threshold.K)
            {
                refusals.Add($"provider_holds_k_unlock_factors:{pair.Key}");
            }
        }

        if (hostDomains.ContainsKey(broker.Host))
        {
            refusals.Add($"broker_on_custodian_host:{broker.Host}");
        }

        if (hostDomains.ContainsKey(profile.Anchor.Host))
        {
            refusals.Add($"anchor_on_custodian_host:{profile.Anchor.Host}");
        }

        if (profile.Anchor.Host == broker.Host)
        {
            refusals.Add($"anchor_on_broker_host:{broker.Host}");
        }

        foreach (var item in profile.Files)
        {
            if (!item.PrivateMaterial)
            {
                continue;
            }

            if (!PrivateFileModes.Contains(item.Mode, StringComparer.Ordinal))
            {
                refusals.Add($"private_file_permissions:{item.Path}");
            }

            if (IsUnder(item.Path, deployment.ProjectRoot))
            {
                refusals.Add($"private_file_in_project_tree:{item.Path}");
            }
        }
    }

    private static void AddToSet(
        Dictionary<string, HashSet<string>> map,
        string key,
        string value)
    {
        if (!map.TryGetValue(key, out var set))
        {
            set = new HashSet<string>(StringComparer.Ordinal);
            map[key] = set;
        }

        set.Add(value);
    }

    private static void Increment(Dictionary<string, long> map, string key)
    {
        map.TryGetValue(key, out var count);
        map[key] = count + 1;
    }

    private static bool IsUnder(string path, string root)
    {
        var trimmed = root.TrimEnd('/');
        return path == trimmed || path.StartsWith(trimmed + "/", StringComparison.Ordinal);
    }
}

/// <summary>Command-line runner for the production profile validator.</summary>
public static class ProductionProfileCli
{
    /// <summary>Runs the profile CLI against the console.</summary>
    public static int Run(string[] argv) => Run(argv, Console.Out);

    /// <summary>
    /// Runs the profile CLI with an explicit output writer. Exit codes: 0
    /// ready, 1 refused report, 2 malformed input or usage.
    /// </summary>
    public static int Run(string[] argv, TextWriter output)
    {
        ArgumentNullException.ThrowIfNull(argv);
        ArgumentNullException.ThrowIfNull(output);
        var args = new Dictionary<string, string>(StringComparer.Ordinal);
        var asJson = false;
        for (var index = 0; index < argv.Length; index++)
        {
            var arg = argv[index];
            if (arg == "--json")
            {
                asJson = true;
            }
            else if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                var name = arg[2..];
                index++;
                if (index >= argv.Length)
                {
                    Emit(output, ErrorPayload($"--{name} requires a value"), asJson);
                    return 2;
                }

                args[name] = argv[index];
            }
        }

        args.TryGetValue("profile", out var profilePath);
        args.TryGetValue("topology", out var topologyPath);
        if (string.IsNullOrEmpty(profilePath) || string.IsNullOrEmpty(topologyPath))
        {
            Emit(output, ErrorPayload("--profile and --topology are required"), asJson);
            return 2;
        }

        CanonValue profile;
        CanonValue topology;
        try
        {
            profile = LoadJsonStrict(profilePath);
            topology = LoadJsonStrict(topologyPath);
        }
        catch (Exception ex) when (IsInputError(ex))
        {
            Emit(output, ErrorPayload(ex.Message), asJson);
            return 2;
        }

        CanonValue? broker = null;
        if (args.TryGetValue("broker", out var brokerPath) && !string.IsNullOrEmpty(brokerPath))
        {
            try
            {
                broker = LoadJsonStrict(brokerPath);
            }
            catch (Exception ex) when (IsInputError(ex))
            {
                Emit(output, ErrorPayload(ex.Message), asJson);
                return 2;
            }
        }

        CanonValue? deployment = null;
        if (args.TryGetValue("deployment", out var deploymentPath) &&
            !string.IsNullOrEmpty(deploymentPath))
        {
            try
            {
                deployment = LoadJsonStrict(deploymentPath);
            }
            catch (Exception ex) when (IsInputError(ex))
            {
                Emit(output, ErrorPayload(ex.Message), asJson);
                return 2;
            }
        }

        ProductionReport report;
        try
        {
            report = ProductionProfileValidator.ValidateValues(
                profile,
                topology,
                broker,
                deployment);
        }
        catch (ProductionPolicyException ex)
        {
            Emit(output, ErrorPayload(ex.Message), asJson);
            return 2;
        }

        Emit(output, report.ToDict(), asJson);
        return report.Ok ? 0 : 1;
    }

    private static bool IsInputError(Exception ex) =>
        ex is ProductionPolicyException or IOException or UnauthorizedAccessException or
            NotSupportedException or ArgumentException;

    private static CanonValue LoadJsonStrict(string path)
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            throw new ProductionPolicyException(ex.Message);
        }

        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new ProductionPolicyException("invalid UTF-8 in JSON input");
        }

        try
        {
            return Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            const string duplicatePrefix = "duplicate key: ";
            if (ex.Message.StartsWith(duplicatePrefix, StringComparison.Ordinal))
            {
                throw new ProductionPolicyException(
                    "duplicate JSON key: " + ex.Message[duplicatePrefix.Length..]);
            }

            throw new ProductionPolicyException(ex.Message);
        }
    }

    private static CanonValue ErrorPayload(string message) => CanonValue.Object(
        ("ok", CanonValue.Bool(false)),
        ("refusals", CanonValue.Array(CanonValue.String($"input_error:{message}"))));

    private static void Emit(TextWriter output, CanonValue payload, bool asJson)
    {
        if (asJson)
        {
            output.Write(Canon.Dumps(payload));
            output.Write('\n');
            return;
        }

        var ok = payload.ObjectValue.TryGetValue("ok", out var okValue) &&
            okValue.Kind == CanonKind.Bool &&
            okValue.BoolValue;
        if (ok)
        {
            output.Write("production profile ready\n");
            return;
        }

        var refusals = payload.ObjectValue.TryGetValue("refusals", out var refusalValue) &&
            refusalValue.Kind == CanonKind.Array
            ? refusalValue.ArrayValue
                .Where(item => item.Kind == CanonKind.String)
                .Select(item => item.StringValue)
                .ToArray()
            : [];
        output.Write("production profile refused: ");
        output.Write(string.Join("; ", refusals));
        output.Write('\n');
    }
}
