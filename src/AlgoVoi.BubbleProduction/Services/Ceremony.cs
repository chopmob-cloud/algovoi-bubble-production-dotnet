using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Base refusal for ceremony validation and execution.</summary>
public class CeremonyException : Exception
{
    /// <summary>Constructs a base coordinator refusal.</summary>
    public CeremonyException(string message) : base(message)
    {
    }
}

/// <summary>Raised when a ceremony request, approval or policy is refused.</summary>
public sealed class CeremonyPolicyException : CeremonyException
{
    /// <summary>Constructs a policy refusal.</summary>
    public CeremonyPolicyException(string message) : base(message)
    {
    }
}

/// <summary>Raised when a one-time certificate or nonce has already been used.</summary>
public sealed class CeremonyReplayException : CeremonyException
{
    /// <summary>Constructs a replay refusal.</summary>
    public CeremonyReplayException(string message) : base(message)
    {
    }
}

/// <summary>Raised when the isolated worker refuses, fails or returns malformed output.</summary>
public sealed class CeremonyWorkerException : CeremonyException
{
    /// <summary>Constructs a worker refusal.</summary>
    public CeremonyWorkerException(string message) : base(message)
    {
    }
}

/// <summary>A validated ceremony threshold policy.</summary>
public sealed class CeremonyPolicy
{
    /// <summary>Default permitted clock skew in seconds.</summary>
    public const long DefaultMaxClockSkew = 60;

    private static readonly string[] WorkerEnvironmentKeys =
    [
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "PATHEXT",
        "TEMP",
        "TMP",
        "HOME",
        "LANG",
        "LC_ALL",
    ];

    /// <summary>Validates and constructs a ceremony policy.</summary>
    public CeremonyPolicy(
        long k,
        long n,
        IReadOnlyDictionary<string, HybridPublicKey>? domainKeys,
        IReadOnlyList<string>? allowedActions,
        long? maxClockSkew = null,
        long? maxEra = null)
    {
        if (k < 2 || n < k)
        {
            throw new CeremonyPolicyException("ceremony requires 2 <= k <= n");
        }

        if (domainKeys is null || domainKeys.Count < n)
        {
            throw new CeremonyPolicyException("ceremony needs at least n registered domains");
        }

        foreach (var domain in domainKeys.Keys)
        {
            if (!Ceremony.IsToken(domain))
            {
                throw new CeremonyPolicyException("domain names must be bounded tokens");
            }
        }

        if (allowedActions is null || allowedActions.Count == 0)
        {
            throw new CeremonyPolicyException("allowed_actions must be a non-empty tuple");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var action in allowedActions)
        {
            if (!Ceremony.IsToken(action))
            {
                throw new CeremonyPolicyException("actions must be bounded tokens");
            }

            if (string.Equals(action, "root", StringComparison.Ordinal))
            {
                throw new CeremonyPolicyException("root-return actions are never allowed");
            }

            if (!seen.Add(action))
            {
                throw new CeremonyPolicyException("allowed_actions must be unique");
            }
        }

        long skew;
        if (maxClockSkew is null)
        {
            skew = DefaultMaxClockSkew;
        }
        else if (maxClockSkew.Value > 0)
        {
            skew = maxClockSkew.Value;
        }
        else
        {
            throw new CeremonyPolicyException("max_clock_skew must be a positive int");
        }

        long eraLimit;
        if (maxEra is null)
        {
            eraLimit = BubbleLife.LifeMaxEpoch;
        }
        else if (maxEra.Value >= 1 && maxEra.Value <= BubbleLife.LifeMaxEpoch)
        {
            eraLimit = maxEra.Value;
        }
        else
        {
            throw new CeremonyPolicyException("max_era is out of range");
        }

        K = k;
        N = n;
        DomainKeys = new SortedDictionary<string, HybridPublicKey>(
            domainKeys.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal),
            StringComparer.Ordinal);
        AllowedActions = allowedActions.ToArray();
        MaxClockSkew = skew;
        MaxEra = eraLimit;
    }

    /// <summary>Approval threshold.</summary>
    public long K { get; }

    /// <summary>Number of registered domains.</summary>
    public long N { get; }

    /// <summary>Registered domain public keys.</summary>
    public IReadOnlyDictionary<string, HybridPublicKey> DomainKeys { get; }

    /// <summary>Allowed ceremony actions.</summary>
    public IReadOnlyList<string> AllowedActions { get; }

    /// <summary>Maximum permitted clock skew in seconds.</summary>
    public long MaxClockSkew { get; }

    /// <summary>Maximum permitted target era.</summary>
    public long MaxEra { get; }

    /// <summary>Returns the allowlisted child environment for the worker process.</summary>
    public static SortedDictionary<string, string> WorkerEnvironment()
    {
        var env = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var key in WorkerEnvironmentKeys)
        {
            var value = Environment.GetEnvironmentVariable(key);
            if (value is not null)
            {
                env[key] = value;
            }
        }

        return env;
    }
}

/// <summary>Arguments for <see cref="Ceremony.MakeCeremonyRequest"/>.</summary>
public sealed class CeremonyRequestArgs
{
    /// <summary>Bounded action token.</summary>
    public string Action { get; set; } = string.Empty;

    /// <summary>64 lowercase hex root commitment.</summary>
    public string RootCommitment { get; set; } = string.Empty;

    /// <summary>Target era (1..=LIFE_MAX_EPOCH).</summary>
    public long TargetEra { get; set; }

    /// <summary>Bounded purpose token.</summary>
    public string Purpose { get; set; } = string.Empty;

    /// <summary>Bounded suite identifier.</summary>
    public string SuiteId { get; set; } = string.Empty;

    /// <summary>Bounded one-time certificate identifier.</summary>
    public string CertificateId { get; set; } = string.Empty;

    /// <summary>Topology object with <c>k</c>, <c>n</c> and <c>domains</c>.</summary>
    public CanonValue? Topology { get; set; }

    /// <summary>64 lowercase hex nonce.</summary>
    public string Nonce { get; set; } = string.Empty;

    /// <summary>Non-negative creation time.</summary>
    public long CreatedAt { get; set; }
}

/// <summary>Static helpers for the transient ceremony coordinator.</summary>
public static class Ceremony
{
    /// <summary>Ceremony request schema.</summary>
    public const string Schema = "bubble-production-ceremony-request-v1";

    /// <summary>Ceremony approval payload type.</summary>
    public const string ApprovalType = "bubble-production-ceremony-approval-v1";

    /// <summary>Ceremony state schema.</summary>
    public const string StateSchema = "bubble-production-ceremony-state-v1";

    /// <summary>Default permitted clock skew in seconds.</summary>
    public const long DefaultMaxClockSkew = CeremonyPolicy.DefaultMaxClockSkew;

    private static readonly ConcurrentDictionary<string, object> PathLocks = new(StringComparer.Ordinal);

    /// <summary>Returns the allowlisted child environment for the worker process.</summary>
    public static SortedDictionary<string, string> WorkerEnvironment() => CeremonyPolicy.WorkerEnvironment();

    /// <summary>Packages an operation object as the <c>Execute</c> options container.</summary>
    public static CanonValue OperationOptions(CanonValue operation) =>
        CanonValue.Object(("operation", operation));

    /// <summary>Validates fields and builds a ceremony request mapping.</summary>
    public static CanonValue MakeCeremonyRequest(CeremonyRequestArgs? args)
    {
        if (args is null)
        {
            throw new CeremonyPolicyException("action must be a bounded token");
        }

        if (!IsToken(args.Action))
        {
            throw new CeremonyPolicyException("action must be a bounded token");
        }

        if (!ProductionValues.IsHex64(args.RootCommitment))
        {
            throw new CeremonyPolicyException("root_commitment must be 64 lowercase hex");
        }

        if (args.TargetEra < 1 || args.TargetEra > BubbleLife.LifeMaxEpoch)
        {
            throw new CeremonyPolicyException("target_era is out of range");
        }

        if (!IsToken(args.Purpose))
        {
            throw new CeremonyPolicyException("purpose must be a bounded token");
        }

        if (!IsToken(args.SuiteId))
        {
            throw new CeremonyPolicyException("suite_id must be a bounded token");
        }

        if (!IsToken(args.CertificateId))
        {
            throw new CeremonyPolicyException("certificate_id must be a bounded token");
        }

        if (!ProductionValues.IsHex64(args.Nonce))
        {
            throw new CeremonyPolicyException("nonce must be 64 lowercase hex");
        }

        if (args.CreatedAt < 0)
        {
            throw new CeremonyPolicyException("created_at must be a non-negative int");
        }

        if (args.Topology is null ||
            args.Topology.Kind != CanonKind.Object ||
            args.Topology.ObjectValue.Count != 3 ||
            !args.Topology.ObjectValue.ContainsKey("k") ||
            !args.Topology.ObjectValue.ContainsKey("n") ||
            !args.Topology.ObjectValue.ContainsKey("domains"))
        {
            throw new CeremonyPolicyException("topology must contain k, n and domains");
        }

        var topology = args.Topology.ObjectValue;
        if (!ProductionValues.TryIntFromValue(topology.GetValueOrDefault("k"), out var topoK) ||
            !ProductionValues.TryIntFromValue(topology.GetValueOrDefault("n"), out var topoN))
        {
            throw new CeremonyPolicyException("topology threshold is invalid");
        }

        if (topoK < 2 || topoN < topoK)
        {
            throw new CeremonyPolicyException("topology threshold is invalid");
        }

        if (!topology.TryGetValue("domains", out var rawDomains) || rawDomains.Kind != CanonKind.Array)
        {
            throw new CeremonyPolicyException("topology domains must match n");
        }

        if (rawDomains.ArrayValue.Count != topoN)
        {
            throw new CeremonyPolicyException("topology domains must match n");
        }

        var domains = new List<CanonValue>();
        var seenDomains = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawDomain in rawDomains.ArrayValue)
        {
            if (rawDomain.Kind != CanonKind.String || !IsToken(rawDomain.StringValue))
            {
                throw new CeremonyPolicyException("topology domains must be bounded tokens");
            }

            if (!seenDomains.Add(rawDomain.StringValue))
            {
                throw new CeremonyPolicyException("topology domains must be unique");
            }

            domains.Add(CanonValue.String(rawDomain.StringValue));
        }

        var topologyValue = CanonValue.Object(
            ("k", CanonValue.Int(topoK)),
            ("n", CanonValue.Int(topoN)),
            ("domains", CanonValue.Array(domains)));
        return CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("action", CanonValue.String(args.Action)),
            ("root_commitment", CanonValue.String(args.RootCommitment)),
            ("target_era", CanonValue.Int(args.TargetEra)),
            ("purpose", CanonValue.String(args.Purpose)),
            ("suite_id", CanonValue.String(args.SuiteId)),
            ("certificate_id", CanonValue.String(args.CertificateId)),
            ("topology", topologyValue),
            ("nonce", CanonValue.String(args.Nonce)),
            ("created_at", CanonValue.Int(args.CreatedAt)));
    }

    /// <summary>Signs one domain approval for a request.</summary>
    public static CanonValue SignCeremonyApproval(
        HybridKeyPair? keypair,
        CanonValue? request,
        string domain)
    {
        if (keypair is null)
        {
            throw new CeremonyPolicyException("approval keypair must be a HybridKeyPair");
        }

        if (request is null || request.Kind != CanonKind.Object)
        {
            throw new CeremonyPolicyException("request must be a dict");
        }

        if (!IsToken(domain))
        {
            throw new CeremonyPolicyException("domain must be a bounded token");
        }

        string digest;
        try
        {
            digest = ProductionCommon.PayloadDigest(request);
        }
        catch (CryptoException ex)
        {
            throw new CeremonyPolicyException(ex.Message);
        }

        var payload = CanonValue.Object(
            ("schema", CanonValue.String(Schema)),
            ("type", CanonValue.String(ApprovalType)),
            ("request_digest", CanonValue.String(digest)),
            ("domain", CanonValue.String(domain)));
        try
        {
            return ProductionCommon.SignPayload(keypair, payload, era: 0);
        }
        catch (CryptoException ex)
        {
            throw new CeremonyPolicyException(ex.Message);
        }
    }

    /// <summary>
    /// Runs <paramref name="callback"/> while holding the per-path ceremony
    /// marker lock. The <c>&lt;state&gt;.lock</c> file is created and left in
    /// place as the reference marker. Exclusion uses an in-process mutex plus
    /// an exclusive OS file lock so concurrent threads and cooperating
    /// processes serialise the one-time guard. The callback receives whether
    /// the marker already existed.
    /// </summary>
    public static T WithCeremonyFileLock<T>(string statePath, Func<bool, T> callback)
    {
        ArgumentNullException.ThrowIfNull(statePath);
        ArgumentNullException.ThrowIfNull(callback);
        var fullStatePath = Path.GetFullPath(statePath);
        var lockPath = fullStatePath + ".lock";
        var mutex = PathLocks.GetOrAdd(lockPath, _ => new object());
        lock (mutex)
        {
            var parent = Path.GetDirectoryName(lockPath) ?? ".";
            try
            {
                Directory.CreateDirectory(parent);
            }
            catch (Exception ex)
            {
                throw new CeremonyException(ex.Message);
            }

            var existed = File.Exists(lockPath);
            FileStream stream;
            try
            {
                stream = OpenLockedMarker(lockPath);
            }
            catch (CeremonyException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new CeremonyException(ex.Message);
            }

            using (stream)
            {
                try
                {
                    return callback(existed);
                }
                finally
                {
                    if (!OperatingSystem.IsMacOS())
                    {
                        try
                        {
                            stream.Unlock(0, 1);
                        }
                        catch (Exception)
                        {
                            // Best effort unlock; closing the handle releases the lock.
                        }
                    }
                }
            }
        }
    }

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

    internal static bool IsAsciiAlphanumeric(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');

    private static FileStream OpenLockedMarker(string lockPath)
    {
        var deadline = Environment.TickCount64 + 30_000;
        while (true)
        {
            FileStream? stream = null;
            try
            {
                stream = new FileStream(
                    lockPath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None);
                if (stream.Length == 0)
                {
                    stream.WriteByte(0);
                    stream.Flush(flushToDisk: true);
                }

                if (!OperatingSystem.IsMacOS())
                {
                    stream.Lock(0, 1);
                }

                if (!OperatingSystem.IsWindows())
                {
                    try
                    {
                        File.SetUnixFileMode(lockPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    }
                    catch (Exception)
                    {
                        // Best effort, matching the references.
                    }
                }

                return stream;
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                stream?.Dispose();
                Thread.Sleep(5);
            }
            catch (Exception)
            {
                stream?.Dispose();
                throw;
            }
        }
    }
}

/// <summary>Options for <see cref="CeremonyCoordinator"/>.</summary>
public sealed class CeremonyCoordinatorOptions
{
    /// <summary>Optional clock returning Unix seconds; defaults to the system clock.</summary>
    public Func<long>? Clock { get; set; }

    /// <summary>
    /// Optional explicit worker command; defaults to the current executable with
    /// the ceremony worker marker argument.
    /// </summary>
    public IReadOnlyList<string>? WorkerCommand { get; set; }

    /// <summary>Optional worker timeout in seconds; defaults to 30.0.</summary>
    public double? WorkerTimeout { get; set; }

    /// <summary>Optional metrics registry updated after each worker invocation.</summary>
    public ProductionMetrics? Metrics { get; set; }

    /// <summary>
    /// Additive test seam: when set, the worker payload JSON is passed to this
    /// delegate instead of spawning a subprocess. It must return the worker exit
    /// code and stdout text. The coordinator still parses the output with the
    /// same protocol checks.
    /// </summary>
    public Func<string, (int ExitCode, string StdOut)>? WorkerTransport { get; set; }
}

/// <summary>
/// Validates and executes one short-lived ceremony request at a time. The
/// coordinator never reconstructs the root; the worker does so transiently and
/// returns only scoped material.
/// </summary>
public sealed class CeremonyCoordinator
{
    private const string CanonNonObjectMessage = "top level JSON value must be an object";

    private readonly object _gate = new();
    private readonly CeremonyPolicy _policy;
    private readonly string _statePath;
    private readonly Func<long> _clock;
    private readonly string[]? _workerCommand;
    private readonly double _workerTimeout;
    private readonly ProductionMetrics? _metrics;
    private readonly Func<string, (int ExitCode, string StdOut)>? _workerTransport;

    /// <summary>Validates configuration and loads existing state.</summary>
    public CeremonyCoordinator(CeremonyPolicy? policy, string statePath, CeremonyCoordinatorOptions? options = null)
    {
        options ??= new CeremonyCoordinatorOptions();
        _metrics = options.Metrics;
        if (policy is null)
        {
            throw new CeremonyPolicyException("policy must be a CeremonyPolicy");
        }

        double timeout;
        if (options.WorkerTimeout is null)
        {
            timeout = 30.0;
        }
        else if (double.IsFinite(options.WorkerTimeout.Value) && options.WorkerTimeout.Value > 0)
        {
            timeout = options.WorkerTimeout.Value;
        }
        else
        {
            throw new CeremonyPolicyException("worker_timeout must be positive");
        }

        ArgumentNullException.ThrowIfNull(statePath);
        _policy = policy;
        _statePath = Path.GetFullPath(statePath);
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _workerCommand = options.WorkerCommand is null ? null : options.WorkerCommand.ToArray();
        _workerTimeout = timeout;
        _workerTransport = options.WorkerTransport;
        _ = LoadState();
    }

    /// <summary>Returns the absolute ceremony state path.</summary>
    public string StatePath => _statePath;

    /// <summary>Returns the coordinator policy.</summary>
    public CeremonyPolicy Policy => _policy;

    /// <summary>Returns the era-vault store path adjacent to the state file.</summary>
    public string VaultStorePath => _statePath + ".vault";

    /// <summary>Redacted representation; never exposes policy or state.</summary>
    public override string ToString() => "CeremonyCoordinator(<policy and state hidden>)";

    /// <summary>
    /// Validates a request and approvals, consumes the one-time values and runs
    /// the operation in the worker. <paramref name="options"/> must be an object
    /// with an <c>operation</c> object.
    /// </summary>
    public CanonValue Execute(CanonValue? request, CanonValue? approvals, CanonValue? options)
    {
        if (options is null ||
            options.Kind != CanonKind.Object ||
            !options.ObjectValue.TryGetValue("operation", out var operationRaw) ||
            operationRaw.Kind != CanonKind.Object)
        {
            throw new CeremonyPolicyException("operation must be a dict");
        }

        var validRequest = ValidateRequest(request, approvals);
        Consume(validRequest);
        var workerOperation = operationRaw;
        var action = request!.ObjectValue["action"].StringValue;
        if (string.Equals(action, "seal", StringComparison.Ordinal) ||
            string.Equals(action, "open", StringComparison.Ordinal))
        {
            workerOperation = CanonValue.Object(
                operationRaw.ObjectValue
                    .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value))
                    .Where(pair => !string.Equals(pair.Key, "vault_store", StringComparison.Ordinal))
                    .Append(new KeyValuePair<string, CanonValue>(
                        "vault_store",
                        CanonValue.String(VaultStorePath))));
        }

        return InvokeWorker(validRequest, workerOperation);
    }

    private CanonValue ValidateRequest(CanonValue? request, CanonValue? approvals)
    {
        if (request is null ||
            request.Kind != CanonKind.Object ||
            request.ObjectValue.Count != 10 ||
            !request.ObjectValue.Keys.All(Key => KeySetContains(Key)))
        {
            throw new CeremonyPolicyException("ceremony request has an unexpected shape");
        }

        var req = request.ObjectValue;
        if (!string.Equals(StringField(request, "schema"), Ceremony.Schema, StringComparison.Ordinal))
        {
            throw new CeremonyPolicyException("ceremony request schema mismatch");
        }

        var action = StringField(request, "action");
        if (!Ceremony.IsToken(action) || !_policy.AllowedActions.Contains(action, StringComparer.Ordinal))
        {
            throw new CeremonyPolicyException("ceremony action is not allowed");
        }

        if (!ProductionValues.IsHex64(StringField(request, "root_commitment")))
        {
            throw new CeremonyPolicyException("root_commitment must be 64 lowercase hex");
        }

        if (!ProductionValues.TryIntFromValue(req.GetValueOrDefault("target_era"), out var targetEra) ||
            targetEra < 1 ||
            targetEra > _policy.MaxEra)
        {
            throw new CeremonyPolicyException("target_era is out of range");
        }

        foreach (var (field, label) in new[]
                 {
                     ("purpose", "purpose must be a bounded token"),
                     ("suite_id", "suite_id must be a bounded token"),
                     ("certificate_id", "certificate_id must be a bounded token"),
                 })
        {
            if (!req.TryGetValue(field, out var value) ||
                value.Kind != CanonKind.String ||
                !Ceremony.IsToken(value.StringValue))
            {
                throw new CeremonyPolicyException(label);
            }
        }

        if (!ProductionValues.IsHex64(StringField(request, "nonce")))
        {
            throw new CeremonyPolicyException("nonce must be 64 lowercase hex");
        }

        if (!ProductionValues.TryIntFromValue(req.GetValueOrDefault("created_at"), out var createdAt))
        {
            throw new CeremonyPolicyException("created_at must be an integer");
        }

        var now = _clock();
        var skew = Math.Abs((decimal)now - createdAt);
        if (skew > _policy.MaxClockSkew)
        {
            throw new CeremonyPolicyException("ceremony request is stale or not yet valid");
        }

        if (!req.TryGetValue("topology", out var topologyValue) ||
            topologyValue.Kind != CanonKind.Object ||
            topologyValue.ObjectValue.Count != 3 ||
            !topologyValue.ObjectValue.Keys.All(CeremonyTopologyKey))
        {
            throw new CeremonyPolicyException("topology must contain k, n and domains");
        }

        var topology = topologyValue.ObjectValue;
        if (!ProductionValues.TryIntFromValue(topology.GetValueOrDefault("k"), out var topoK) ||
            !ProductionValues.TryIntFromValue(topology.GetValueOrDefault("n"), out var topoN) ||
            topoK != _policy.K ||
            topoN != _policy.N)
        {
            throw new CeremonyPolicyException("topology threshold does not match policy");
        }

        if (!topology.TryGetValue("domains", out var domainsRaw) || domainsRaw.Kind != CanonKind.Array)
        {
            throw new CeremonyPolicyException("topology domains do not match registered domains");
        }

        if (domainsRaw.ArrayValue.Count != _policy.N ||
            domainsRaw.ArrayValue.Count != _policy.DomainKeys.Count)
        {
            throw new CeremonyPolicyException("topology domains do not match registered domains");
        }

        var seenDomains = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawDomain in domainsRaw.ArrayValue)
        {
            if (rawDomain.Kind != CanonKind.String ||
                !_policy.DomainKeys.ContainsKey(rawDomain.StringValue) ||
                !seenDomains.Add(rawDomain.StringValue))
            {
                throw new CeremonyPolicyException("topology domains do not match registered domains");
            }
        }

        if (approvals is null || approvals.Kind != CanonKind.Array)
        {
            throw new CeremonyPolicyException("approvals must be a list");
        }

        string digest;
        try
        {
            digest = ProductionCommon.PayloadDigest(request);
        }
        catch (CryptoException ex)
        {
            throw new CeremonyPolicyException(ex.Message);
        }

        var seenApprovalDomains = new HashSet<string>(StringComparer.Ordinal);
        var verified = new List<string>();
        foreach (var approval in approvals.ArrayValue)
        {
            if (approval.Kind != CanonKind.Object)
            {
                throw new CeremonyPolicyException("approval must be a signed statement");
            }

            if (!approval.ObjectValue.TryGetValue("payload", out var payload) ||
                payload.Kind != CanonKind.Object ||
                payload.ObjectValue.Count != 4 ||
                !payload.ObjectValue.Keys.All(CeremonyApprovalPayloadKey))
            {
                throw new CeremonyPolicyException("approval payload has an unexpected shape");
            }

            var domain = StringField(payload, "domain");
            if (!Ceremony.IsToken(domain) || !_policy.DomainKeys.TryGetValue(domain, out var domainKey))
            {
                throw new CeremonyPolicyException("approval names an unregistered domain");
            }

            if (seenApprovalDomains.Contains(domain))
            {
                throw new CeremonyPolicyException("duplicate approval domain");
            }

            if (!ProductionCommon.VerifySignedStatement(approval, domainKey, expectedEra: 0))
            {
                throw new CeremonyPolicyException("approval signature is invalid");
            }

            if (!string.Equals(StringField(payload, "schema"), Ceremony.Schema, StringComparison.Ordinal) ||
                !string.Equals(StringField(payload, "type"), Ceremony.ApprovalType, StringComparison.Ordinal) ||
                !string.Equals(StringField(payload, "request_digest"), digest, StringComparison.Ordinal))
            {
                throw new CeremonyPolicyException("approval is not bound to this request");
            }

            seenApprovalDomains.Add(domain);
            verified.Add(domain);
        }

        if (verified.Count < _policy.K)
        {
            throw new CeremonyPolicyException("insufficient ceremony approvals");
        }

        return request;
    }

    private CeremonyState LoadState()
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(_statePath);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new CeremonyState();
        }
        catch (Exception)
        {
            throw new CeremonyException("ceremony state is unreadable");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new CeremonyException("ceremony state is unreadable");
        }

        CanonValue record;
        try
        {
            record = Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            if (string.Equals(ex.Message, CanonNonObjectMessage, StringComparison.Ordinal) ||
                ex.Message.StartsWith("duplicate key", StringComparison.Ordinal))
            {
                throw new CeremonyException("ceremony state is malformed");
            }

            throw new CeremonyException("ceremony state is unreadable");
        }

        var fields = record.ObjectValue;
        if (fields.Count != 3 ||
            !fields.ContainsKey("schema") ||
            !fields.ContainsKey("certificates") ||
            !fields.ContainsKey("nonces") ||
            !string.Equals(StringField(record, "schema"), Ceremony.StateSchema, StringComparison.Ordinal) ||
            fields["certificates"].Kind != CanonKind.Array ||
            fields["nonces"].Kind != CanonKind.Array)
        {
            throw new CeremonyException("ceremony state is malformed");
        }

        var certificates = new List<string>();
        foreach (var rawCert in fields["certificates"].ArrayValue)
        {
            if (rawCert.Kind != CanonKind.String || !Ceremony.IsToken(rawCert.StringValue))
            {
                throw new CeremonyException("ceremony state is malformed");
            }

            certificates.Add(rawCert.StringValue);
        }

        var nonces = new List<string>();
        foreach (var rawNonce in fields["nonces"].ArrayValue)
        {
            if (rawNonce.Kind != CanonKind.String || !ProductionValues.IsHex64(rawNonce.StringValue))
            {
                throw new CeremonyException("ceremony state is malformed");
            }

            nonces.Add(rawNonce.StringValue);
        }

        return new CeremonyState
        {
            Certificates = certificates,
            Nonces = nonces,
        };
    }

    private void SaveState(CeremonyState state)
    {
        var dir = Path.GetDirectoryName(_statePath);
        if (string.IsNullOrEmpty(dir))
        {
            throw new CeremonyException("ceremony state is unreadable");
        }

        var temp = _statePath + ".tmp";
        var record = CanonValue.Object(
            ("certificates", CanonValue.Array(state.Certificates.Select(item => CanonValue.String(item)))),
            ("nonces", CanonValue.Array(state.Nonces.Select(item => CanonValue.String(item)))),
            ("schema", CanonValue.String(Ceremony.StateSchema)));
        try
        {
            Directory.CreateDirectory(dir);
            using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                WriteAll.Sync(stream, Bytes.Utf8(Canon.Dumps(record)));
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, _statePath, overwrite: true);
            ProductionCommon.FsyncDirectory(dir);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(_statePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch (Exception)
                {
                    // Best effort, matching the references.
                }
            }
        }
        catch (CeremonyException)
        {
            TryDelete(temp);
            throw;
        }
        catch (Exception ex)
        {
            TryDelete(temp);
            throw new CeremonyException(ex.Message);
        }
    }

    private void Consume(CanonValue request)
    {
        lock (_gate)
        {
            Ceremony.WithCeremonyFileLock(_statePath, lockExisted =>
            {
                CeremonyState current;
                if (!File.Exists(_statePath))
                {
                    if (lockExisted)
                    {
                        throw new CeremonyException("ceremony state is missing after prior use");
                    }

                    current = new CeremonyState();
                }
                else
                {
                    current = LoadState();
                }

                var certificates = new SortedSet<string>(current.Certificates, StringComparer.Ordinal);
                var nonces = new SortedSet<string>(current.Nonces, StringComparer.Ordinal);
                var certificateId = StringField(request, "certificate_id");
                var nonce = StringField(request, "nonce");
                if (certificates.Contains(certificateId))
                {
                    throw new CeremonyReplayException("certificate already used");
                }

                if (nonces.Contains(nonce))
                {
                    throw new CeremonyReplayException("nonce already used");
                }

                certificates.Add(certificateId);
                nonces.Add(nonce);
                var next = new CeremonyState
                {
                    Certificates = certificates.ToList(),
                    Nonces = nonces.ToList(),
                };
                SaveState(next);
                return true;
            });
        }
    }

    private CanonValue InvokeWorker(CanonValue request, CanonValue operation)
    {
        var started = Stopwatch.GetTimestamp();
        try
        {
            return InvokeWorkerInner(request, operation);
        }
        finally
        {
            UpdateMetrics(Stopwatch.GetElapsedTime(started).TotalSeconds);
        }
    }

    private void UpdateMetrics(double elapsedSeconds)
    {
        if (_metrics is null)
        {
            return;
        }

        try
        {
            _metrics.SetValue("ceremony_latency_seconds", elapsedSeconds);
        }
        catch (MetricsException)
        {
            // Metrics must never turn a result into a different result.
        }
    }

    private CanonValue InvokeWorkerInner(CanonValue request, CanonValue operation)
    {
        static CeremonyWorkerException WorkerError(string message) => new(message);
        string[] command;
        if (_workerCommand is not null)
        {
            command = _workerCommand;
        }
        else
        {
            var executable = Environment.ProcessPath;
            if (string.IsNullOrEmpty(executable))
            {
                throw WorkerError("ceremony worker failed to start or timed out");
            }

            command = [executable!, CeremonyWorker.WorkerMarker];
        }

        if (command.Length == 0 || string.IsNullOrEmpty(command[0]))
        {
            throw WorkerError("ceremony worker failed to start or timed out");
        }

        var payloadText = Canon.Dumps(CanonValue.Object(
            ("request", request),
            ("operation", operation)));
        int exitCode;
        string stdOut;
        if (_workerTransport is not null)
        {
            (exitCode, stdOut) = _workerTransport(payloadText);
        }
        else
        {
            (exitCode, stdOut) = RunSubprocess(command, payloadText);
        }

        return ParseWorkerOutput(stdOut, exitCode);
    }

    private (int ExitCode, string StdOut) RunSubprocess(string[] command, string payloadText)
    {
        static CeremonyWorkerException WorkerError(string message) => new(message);
        var info = new ProcessStartInfo(command[0])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        for (var i = 1; i < command.Length; i++)
        {
            info.ArgumentList.Add(command[i]);
        }

        info.Environment.Clear();
        foreach (var pair in CeremonyPolicy.WorkerEnvironment())
        {
            info.Environment[pair.Key] = pair.Value;
        }

        Process? process;
        try
        {
            process = Process.Start(info);
        }
        catch (Exception)
        {
            throw WorkerError("ceremony worker failed to start or timed out");
        }

        if (process is null)
        {
            throw WorkerError("ceremony worker failed to start or timed out");
        }

        using (process)
        {
            var stdout = string.Empty;
            var stdoutDone = new ManualResetEventSlim(false);
            var stderrDone = new ManualResetEventSlim(false);
            var stdinDone = new ManualResetEventSlim(false);
            // Dedicated threads (never threadpool tasks) keep the timeout race
            // independent of pipe EOF: WaitForExit(int) and async stream reads can
            // wait on output EOF, letting an unresponsive child outlive the timeout.
            var readerThread = new Thread(() =>
            {
                try
                {
                    stdout = process.StandardOutput.ReadToEnd();
                }
                catch (Exception)
                {
                    // A killed worker closes stdout without a usable payload.
                }
                finally
                {
                    stdoutDone.Set();
                }
            })
            {
                IsBackground = true,
            };
            var errorThread = new Thread(() =>
            {
                try
                {
                    process.StandardError.ReadToEnd();
                }
                catch (Exception)
                {
                    // stderr is diagnostic only.
                }
                finally
                {
                    stderrDone.Set();
                }
            })
            {
                IsBackground = true,
            };
            var writerThread = new Thread(() =>
            {
                try
                {
                    var bytes = Encoding.UTF8.GetBytes(payloadText);
                    process.StandardInput.BaseStream.Write(bytes, 0, bytes.Length);
                    process.StandardInput.BaseStream.Flush();
                }
                catch (Exception)
                {
                    // A closed stdin pipe is reported through the worker result.
                }
                finally
                {
                    try
                    {
                        process.StandardInput.Close();
                    }
                    catch (Exception)
                    {
                        // Ignore close races after a kill.
                    }

                    stdinDone.Set();
                }
            })
            {
                IsBackground = true,
            };
            try
            {
                readerThread.Start();
                errorThread.Start();
                writerThread.Start();
            }
            catch (Exception)
            {
                TryKill(process);
                throw WorkerError("ceremony worker failed to start or timed out");
            }

            var timeoutMs = (long)Math.Ceiling(_workerTimeout * 1000.0);
            timeoutMs = Math.Clamp(timeoutMs, 1, int.MaxValue - 1);
            var started = Stopwatch.GetTimestamp();
            var exited = false;
            while (true)
            {
                try
                {
                    exited = process.HasExited;
                }
                catch (Exception)
                {
                    exited = false;
                }

                if (exited || Stopwatch.GetElapsedTime(started).TotalMilliseconds >= timeoutMs)
                {
                    break;
                }

                Thread.Sleep(5);
            }

            if (!exited)
            {
                TryKill(process);
                // Do not block on the pipe threads: a child that never reads
                // stdin leaves the writer blocked until the pipe closes.
                stdoutDone.Wait(50);
                stderrDone.Wait(50);
                stdinDone.Wait(50);
                throw WorkerError("ceremony worker failed to start or timed out");
            }

            stdoutDone.Wait(5000);
            stderrDone.Wait(2000);
            stdinDone.Wait(2000);
            try
            {
                return (process.ExitCode, stdout);
            }
            catch (Exception)
            {
                throw WorkerError("ceremony worker failed to start or timed out");
            }
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception)
        {
            // Best effort kill.
        }

        try
        {
            process.WaitForExit(5000);
        }
        catch (Exception)
        {
            // Best effort reap.
        }
    }

    private static CanonValue ParseWorkerOutput(string stdOut, int exitCode)
    {
        static CeremonyWorkerException WorkerError(string message) => new(message);
        var lines = stdOut
            .Split('\n')
            .Select(line => line.TrimEnd('\r'))
            .Where(line => !string.IsNullOrWhiteSpace(line))
            .ToList();
        if (lines.Count == 0)
        {
            throw WorkerError("ceremony worker returned no result");
        }

        var last = lines[^1];
        CanonValue parsed;
        try
        {
            parsed = Canon.Loads(last);
        }
        catch (CanonException ex)
        {
            if (string.Equals(ex.Message, CanonNonObjectMessage, StringComparison.Ordinal) ||
                ex.Message.StartsWith("duplicate key", StringComparison.Ordinal))
            {
                throw WorkerError("ceremony worker result has an unexpected shape");
            }

            throw WorkerError("ceremony worker result is not JSON");
        }

        var fields = parsed.ObjectValue;
        if (fields.Count != 3 ||
            !fields.ContainsKey("ok") ||
            !fields.ContainsKey("result") ||
            !fields.ContainsKey("error"))
        {
            throw WorkerError("ceremony worker result has an unexpected shape");
        }

        var ok = fields["ok"].Kind == CanonKind.Bool && fields["ok"].BoolValue;
        if (!ok)
        {
            var errorValue = fields["error"].Kind == CanonKind.String && fields["error"].StringValue.Length > 0
                ? fields["error"].StringValue
                : "invalid error";
            throw WorkerError($"ceremony worker refused: {errorValue}");
        }

        if (exitCode != 0)
        {
            throw WorkerError("ceremony worker exited non-zero");
        }

        if (fields["result"].Kind != CanonKind.Object)
        {
            throw WorkerError("ceremony worker result payload is invalid");
        }

        return fields["result"];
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

    private static string StringField(CanonValue obj, string key) =>
        obj.Kind == CanonKind.Object &&
        obj.ObjectValue.TryGetValue(key, out var value) &&
        value.Kind == CanonKind.String
            ? value.StringValue
            : string.Empty;

    private static readonly HashSet<string> RequestKeySet = new(StringComparer.Ordinal)
    {
        "schema",
        "action",
        "root_commitment",
        "target_era",
        "purpose",
        "suite_id",
        "certificate_id",
        "topology",
        "nonce",
        "created_at",
    };

    private static readonly HashSet<string> ApprovalPayloadKeySet = new(StringComparer.Ordinal)
    {
        "schema",
        "type",
        "request_digest",
        "domain",
    };

    private static readonly HashSet<string> TopologyKeySet = new(StringComparer.Ordinal)
    {
        "k",
        "n",
        "domains",
    };

    private static bool KeySetContains(string key) => RequestKeySet.Contains(key);

    private static bool CeremonyApprovalPayloadKey(string key) => ApprovalPayloadKeySet.Contains(key);

    private static bool CeremonyTopologyKey(string key) => TopologyKeySet.Contains(key);

    private sealed class CeremonyState
    {
        public IReadOnlyList<string> Certificates { get; init; } = [];

        public IReadOnlyList<string> Nonces { get; init; } = [];
    }
}
