using System.Globalization;
using System.Net.Sockets;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Transport;

namespace AlgoVoi.BubbleProduction.Broker;

/// <summary>Broker refusal, policy, state or transport failure classification.</summary>
public enum BrokerErrorKind
{
    /// <summary>Base broker refusal and transport failure.</summary>
    Base,

    /// <summary>Malformed policy or unsupported operations.</summary>
    Policy,

    /// <summary>Persistent nonce or rate state unreadable or unwritable.</summary>
    State,

    /// <summary>Local client configuration or transport failure.</summary>
    Client,

    /// <summary>Broker response failed pinning or signed binding checks.</summary>
    Auth,
}

/// <summary>Raised for broker refusals, policy, state, client or auth failures.</summary>
public sealed class BrokerException : Exception
{
    /// <summary>Constructs a broker refusal of the given kind.</summary>
    public BrokerException(BrokerErrorKind kind, string message) : base(message)
    {
        Kind = kind;
    }

    /// <summary>The error taxonomy kind.</summary>
    public BrokerErrorKind Kind { get; }

    /// <summary>Reports whether this is the base broker error kind.</summary>
    public bool IsBase => Kind == BrokerErrorKind.Base;

    /// <summary>Reports whether this is a policy refusal.</summary>
    public bool IsPolicy => Kind == BrokerErrorKind.Policy;

    /// <summary>Reports whether this is a persistent state refusal.</summary>
    public bool IsState => Kind == BrokerErrorKind.State;

    /// <summary>Reports whether this is a client error (client or auth).</summary>
    public bool IsClient => Kind == BrokerErrorKind.Client || Kind == BrokerErrorKind.Auth;

    /// <summary>Reports whether this is an authentication/pinning refusal.</summary>
    public bool IsAuth => Kind == BrokerErrorKind.Auth;

    /// <summary>Constructs a base broker refusal.</summary>
    public static BrokerException Base(string message) => new(BrokerErrorKind.Base, message);

    /// <summary>Constructs a policy refusal.</summary>
    public static BrokerException Policy(string message) => new(BrokerErrorKind.Policy, message);

    /// <summary>Constructs a persistent state refusal.</summary>
    public static BrokerException State(string message) => new(BrokerErrorKind.State, message);

    /// <summary>Constructs a client refusal.</summary>
    public static BrokerException Client(string message) => new(BrokerErrorKind.Client, message);

    /// <summary>Constructs an authentication refusal.</summary>
    public static BrokerException Auth(string message) => new(BrokerErrorKind.Auth, message);
}

/// <summary>Protocol constants and shared helpers for the broker modules.</summary>
public static class BrokerService
{
    /// <summary>Broker request/response protocol identifier.</summary>
    public const string ProtocolId = "bubble-production-broker-v1";

    /// <summary>Broker version reported in health and response payloads.</summary>
    public const string Version = "0.1.0";

    /// <summary>Signing algorithm required by the broker and its clients.</summary>
    public const string SignAlgorithm = SignerAdapter.SignerAlgorithm;

    /// <summary>Maximum framed request line accepted by the Unix socket server.</summary>
    public const int MaxRequestBytes = 65_536;

    /// <summary>Maximum canonical request body size.</summary>
    public const int MaxBodyBytes = 32_768;

    /// <summary>Default allowed clock skew in seconds.</summary>
    public const long DefaultClockSkew = 60;

    /// <summary>Default per-caller request limit.</summary>
    public const long DefaultRateLimit = 10;

    /// <summary>Default rate window in seconds.</summary>
    public const long DefaultRateWindow = 60;

    /// <summary>Default nonce replay window in seconds.</summary>
    public const long DefaultNonceTtl = 86_400;

    /// <summary>Persistent broker state schema identifier.</summary>
    public const string StateSchema = "bubble-production-broker-state-v1";

    /// <summary>Supported broker operations.</summary>
    public static readonly string[] Operations = ["health", "public_key", "sign", "ceremony"];

    /// <summary>Exact signed-request payload keys.</summary>
    public static readonly string[] RequestPayloadKeys =
    [
        "protocol",
        "caller_id",
        "operation",
        "key_id",
        "algorithm",
        "nonce",
        "created_at",
        "body",
        "body_digest",
    ];

    /// <summary>Exact signed-response payload keys.</summary>
    public static readonly string[] ResponsePayloadKeys =
    [
        "protocol",
        "broker_version",
        "request_digest",
        "ok",
        "result",
        "error",
        "created_at",
    ];

    /// <summary>Exact statement keys.</summary>
    public static readonly string[] StatementKeys =
    [
        "payload",
        "suite_id",
        "era",
        "classical_signature",
        "pqc_signature",
    ];

    internal const int MaxTokenLength = 64;
    internal const int Hex64Length = 64;

    internal static readonly string[] BadAuthReasons =
    [
        "unknown caller",
        "invalid request signature",
        "caller mismatch",
        "stale request",
        "invalid request timestamp",
        "nonce must be 64 lowercase hex characters",
        "replayed nonce",
    ];

    /// <summary>
    /// Reports whether <paramref name="text"/> is a bounded audit/broker token
    /// matching <c>^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$</c>.
    /// </summary>
    public static bool IsValidToken(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxTokenLength)
        {
            return false;
        }

        if (!IsAsciiAlphanumeric(text[0]))
        {
            return false;
        }

        for (var index = 1; index < text.Length; index++)
        {
            var c = text[index];
            if (!IsAsciiAlphanumeric(c) && c != '_' && c != '.' && c != ':' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Reports whether <paramref name="text"/> is exactly 64 lowercase hex characters.</summary>
    public static bool IsHex64(string? text)
    {
        if (text is null || text.Length != Hex64Length)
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

    /// <summary>Reports whether <paramref name="map"/> is an object with exactly the keys in <paramref name="keys"/>.</summary>
    public static bool HasExactKeys(CanonValue? map, params string[] keys)
    {
        if (map is null || map.Kind != CanonKind.Object)
        {
            return false;
        }

        var fields = map.ObjectValue;
        if (fields.Count != keys.Length)
        {
            return false;
        }

        foreach (var key in keys)
        {
            if (!fields.ContainsKey(key))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Parses one strict JSON value preserving integers. Duplicate keys, lone
    /// surrogates and trailing data fail closed.
    /// </summary>
    public static CanonValue ParseJsonValue(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var wrapped = "{\"v\":" + text + "}";
        var parsed = Canon.Loads(wrapped);
        if (!parsed.ObjectValue.TryGetValue("v", out var value))
        {
            throw new CanonException("missing parsed value");
        }

        return value;
    }

    /// <summary>Returns the stable 64-hex broker-key fingerprint used for pinning.</summary>
    public static string KeyFingerprint(HybridPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var material = Bytes.ConcatBytes(
            Bytes.Utf8("bubble-production-broker-key-v1"),
            publicKey.Classical,
            publicKey.Pqc);
        return EraKdf.Sha256Hex(material);
    }

    /// <summary>
    /// Parses an <c>allowed_uids</c> JSON value: <c>null</c>, an object of
    /// <c>uid -&gt; bool</c> (false entries ignored), or a list of integer UIDs.
    /// </summary>
    public static HashSet<long>? ParseAllowedUids(CanonValue value)
    {
        ArgumentNullException.ThrowIfNull(value);
        switch (value.Kind)
        {
            case CanonKind.Null:
                return null;
            case CanonKind.Object:
            {
                var result = new HashSet<long>();
                foreach (var pair in value.ObjectValue)
                {
                    if (!TryParseDecimalInt64(pair.Key, out var uid))
                    {
                        throw BrokerException.Policy("allowed_uids must be a frozenset or None");
                    }

                    if (pair.Value.Kind != CanonKind.Bool)
                    {
                        throw BrokerException.Policy("allowed_uids must be a frozenset or None");
                    }

                    if (pair.Value.BoolValue)
                    {
                        result.Add(uid);
                    }
                }

                return result;
            }
            case CanonKind.Array:
            {
                var result = new HashSet<long>();
                foreach (var item in value.ArrayValue)
                {
                    if (!ProductionValues.TryStrictIntFromValue(item, out var uid))
                    {
                        throw BrokerException.Policy("allowed_uids must be a frozenset or None");
                    }

                    result.Add(uid);
                }

                return result;
            }
            default:
                throw BrokerException.Policy("allowed_uids must be a frozenset or None");
        }
    }

    /// <summary>Generates a default 64-hex request nonce for broker clients.</summary>
    public static string DefaultBrokerNonce()
    {
        try
        {
            return Bytes.BytesToHex(Bytes.RandomBytes(32));
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    internal static bool ContainsString(IReadOnlyList<string> list, string needle)
    {
        foreach (var item in list)
        {
            if (string.Equals(item, needle, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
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

    internal static bool TryGetString(CanonValue? value, string key, out string text)
    {
        text = string.Empty;
        if (value is null || value.Kind != CanonKind.Object)
        {
            return false;
        }

        if (value.ObjectValue.TryGetValue(key, out var field) && field.Kind == CanonKind.String)
        {
            text = field.StringValue;
            return true;
        }

        return false;
    }

    internal static bool IsBrokerOperation(string operation) =>
        Array.IndexOf(Operations, operation) >= 0;

    private static bool TryParseDecimalInt64(string text, out long value)
    {
        value = 0;
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var c in text)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
        }

        return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/// <summary>One audit append request (mirrors <c>AuditEntry</c>).</summary>
public sealed class BrokerAuditEntry
{
    /// <summary>Record type token (<c>policy_refusal</c>, <c>sign</c>, ...).</summary>
    public string RecordType { get; set; } = string.Empty;

    /// <summary>Sanitized caller token.</summary>
    public string Caller { get; set; } = string.Empty;

    /// <summary>Sanitized operation token.</summary>
    public string Operation { get; set; } = string.Empty;

    /// <summary>Sanitized key id token.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Sanitized algorithm token.</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>Request payload digest (64 hex).</summary>
    public string RequestDigest { get; set; } = string.Empty;

    /// <summary>Outcome token (<c>authorized</c> or <c>refused</c>).</summary>
    public string Outcome { get; set; } = string.Empty;

    /// <summary>Optional message digest (64 hex or empty).</summary>
    public string MessageDigest { get; set; } = string.Empty;
}

/// <summary>
/// Audit sink seam used by <see cref="BrokerEngine"/>. The signed audit log
/// implements this seam by writing, fsyncing and anchoring one record. Any
/// error blocks authority and is returned unchanged from request handling.
/// </summary>
public interface IBrokerAuditSink
{
    /// <summary>Appends one audit entry and returns the stored record mapping.</summary>
    CanonValue Append(BrokerAuditEntry entry);
}

/// <summary>One authenticated broker caller's policy.</summary>
public sealed class CallerPolicy
{
    /// <summary>Validates and builds a caller policy.</summary>
    public CallerPolicy(
        string? callerId,
        HybridPublicKey? publicKey,
        IEnumerable<string>? operations,
        IEnumerable<string>? algorithms,
        IEnumerable<string>? keyIds)
    {
        if (!BrokerService.IsValidToken(callerId))
        {
            throw BrokerException.Policy("caller_id must be a bounded token");
        }

        if (publicKey is null)
        {
            throw BrokerException.Policy("caller public_key must be a HybridPublicKey");
        }

        var validatedOperations = StringList(operations, "operations", allowEmpty: false);
        var validatedAlgorithms = StringList(algorithms, "algorithms", allowEmpty: false);
        var validatedKeyIds = keyIds is null
            ? new List<string>()
            : StringList(keyIds, "key_ids", allowEmpty: true);
        if (validatedKeyIds.Count == 0)
        {
            validatedKeyIds = new List<string>();
        }

        foreach (var operation in validatedOperations)
        {
            if (!BrokerService.IsBrokerOperation(operation))
            {
                throw BrokerException.Policy($"unsupported caller operation: {operation}");
            }
        }

        CallerId = callerId!;
        PublicKey = publicKey;
        Operations = validatedOperations;
        Algorithms = validatedAlgorithms;
        KeyIds = validatedKeyIds;
    }

    /// <summary>Caller identifier.</summary>
    public string CallerId { get; }

    /// <summary>Caller hybrid public key used to verify signed requests.</summary>
    public HybridPublicKey PublicKey { get; }

    /// <summary>Allowed operations (non-empty, unique tokens).</summary>
    public IReadOnlyList<string> Operations { get; }

    /// <summary>Allowed algorithms (non-empty, unique tokens).</summary>
    public IReadOnlyList<string> Algorithms { get; }

    /// <summary>
    /// Allowed signer key ids (unique tokens; empty means none for
    /// <c>public_key</c>/<c>sign</c>).
    /// </summary>
    public IReadOnlyList<string> KeyIds { get; }

    private static List<string> StringList(IEnumerable<string>? values, string fieldName, bool allowEmpty)
    {
        if (values is null)
        {
            throw BrokerException.Policy($"{fieldName} must be a tuple");
        }

        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in values)
        {
            if (list.Count == 0 && !allowEmpty && item is null)
            {
                throw BrokerException.Policy($"{fieldName} must be a bounded token");
            }

            if (!BrokerService.IsValidToken(item))
            {
                throw BrokerException.Policy($"{fieldName} must be a bounded token");
            }

            if (!seen.Add(item!))
            {
                throw BrokerException.Policy($"{fieldName} must be unique");
            }

            list.Add(item!);
        }

        if (list.Count == 0 && !allowEmpty)
        {
            throw BrokerException.Policy($"{fieldName} must be a non-empty tuple");
        }

        return list;
    }
}

/// <summary>Configures <see cref="BrokerState.CheckAndRecord"/>.</summary>
public sealed class BrokerStateCheckArgs
{
    /// <summary>Caller token owning the rate bucket.</summary>
    public string CallerId { get; set; } = string.Empty;

    /// <summary>Request nonce (64 lowercase hex).</summary>
    public string Nonce { get; set; } = string.Empty;

    /// <summary>Current clock value in seconds.</summary>
    public long Now { get; set; }

    /// <summary>Maximum accepted requests per window.</summary>
    public long Limit { get; set; }

    /// <summary>Rate window in seconds.</summary>
    public long Window { get; set; }

    /// <summary>Nonce replay TTL in seconds.</summary>
    public long NonceTtl { get; set; }
}

/// <summary>Durable nonce replay and caller rate state with atomic file updates.</summary>
public sealed class BrokerState
{
    private readonly object _gate = new();
    private readonly string _path;
    private BrokerStateData _data;

    /// <summary>Loads or initialises persistent broker state.</summary>
    public BrokerState(string statePath)
    {
        ArgumentNullException.ThrowIfNull(statePath);
        _path = statePath;
        _data = Load();
    }

    /// <summary>
    /// Validates replay and rate limits and persists the new state. Returns an
    /// empty string when the request is accepted, or the refusal reason
    /// (<c>replayed nonce</c>, <c>rate limit exceeded</c>).
    /// </summary>
    public string CheckAndRecord(BrokerStateCheckArgs args)
    {
        ArgumentNullException.ThrowIfNull(args);
        lock (_gate)
        {
            var nonces = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (var pair in _data.Nonces)
            {
                if (pair.Value > args.Now)
                {
                    nonces[pair.Key] = pair.Value;
                }
            }

            var cutoff = unchecked(args.Now - args.Window);
            var rate = new Dictionary<string, List<long>>(StringComparer.Ordinal);
            foreach (var pair in _data.Rate)
            {
                var filtered = new List<long>();
                foreach (var stamp in pair.Value)
                {
                    if (stamp > cutoff)
                    {
                        filtered.Add(stamp);
                    }
                }

                rate[pair.Key] = filtered;
            }

            if (nonces.ContainsKey(args.Nonce))
            {
                var next = new BrokerStateData { Nonces = nonces, Rate = rate };
                var saved = TrySave(next);
                _data = next;
                if (!saved)
                {
                    throw BrokerException.State("broker state could not be persisted");
                }

                return "replayed nonce";
            }

            if (!rate.TryGetValue(args.CallerId, out var entries))
            {
                entries = new List<long>();
                rate[args.CallerId] = entries;
            }

            if (entries.Count >= args.Limit)
            {
                var next = new BrokerStateData { Nonces = nonces, Rate = rate };
                var saved = TrySave(next);
                _data = next;
                if (!saved)
                {
                    throw BrokerException.State("broker state could not be persisted");
                }

                return "rate limit exceeded";
            }

            nonces[args.Nonce] = unchecked(args.Now + args.NonceTtl);
            entries.Add(args.Now);
            var updated = new BrokerStateData { Nonces = nonces, Rate = rate };
            if (!TrySave(updated))
            {
                throw BrokerException.State("broker state could not be persisted");
            }

            _data = updated;
            return string.Empty;
        }
    }

    /// <summary>Returns the in-memory state in its serialised mapping shape.</summary>
    public CanonValue Snapshot()
    {
        lock (_gate)
        {
            return SerializeValue(_data);
        }
    }

    private static CanonValue SerializeValue(BrokerStateData data)
    {
        var noncePairs = new List<KeyValuePair<string, CanonValue>>();
        foreach (var pair in data.Nonces)
        {
            noncePairs.Add(new KeyValuePair<string, CanonValue>(pair.Key, CanonValue.Int(pair.Value)));
        }

        var ratePairs = new List<KeyValuePair<string, CanonValue>>();
        foreach (var pair in data.Rate)
        {
            var stamps = new List<CanonValue>();
            foreach (var stamp in pair.Value)
            {
                stamps.Add(CanonValue.Int(stamp));
            }

            ratePairs.Add(new KeyValuePair<string, CanonValue>(pair.Key, CanonValue.Array(stamps)));
        }

        return CanonValue.Object(
            ("nonces", CanonValue.Object(noncePairs)),
            ("rate", CanonValue.Object(ratePairs)),
            ("schema", CanonValue.String(BrokerService.StateSchema)));
    }

    private static byte[] SerializeState(BrokerStateData data) =>
        Canon.CanonicalBytes(SerializeValue(data));

    private BrokerStateData Load()
    {
        if (!File.Exists(_path))
        {
            return new BrokerStateData();
        }

        string raw;
        try
        {
            var bytes = File.ReadAllBytes(_path);
            raw = new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (Exception)
        {
            throw BrokerException.State("broker state is unreadable");
        }

        CanonValue parsed;
        try
        {
            parsed = Canon.Loads(raw);
        }
        catch (CanonException error)
        {
            if (string.Equals(error.Message, "top level JSON value must be an object", StringComparison.Ordinal))
            {
                throw BrokerException.State("broker state is malformed");
            }

            throw BrokerException.State("broker state is unreadable");
        }

        var fields = parsed.ObjectValue;
        if (fields.Count != 3 ||
            !fields.ContainsKey("schema") ||
            !fields.ContainsKey("nonces") ||
            !fields.ContainsKey("rate"))
        {
            throw BrokerException.State("broker state is malformed");
        }

        var schemaOk = fields["schema"].Kind == CanonKind.String &&
                       string.Equals(fields["schema"].StringValue, BrokerService.StateSchema, StringComparison.Ordinal);
        if (fields["nonces"].Kind != CanonKind.Object || fields["rate"].Kind != CanonKind.Object || !schemaOk)
        {
            throw BrokerException.State("broker state is malformed");
        }

        var nonces = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var pair in fields["nonces"].ObjectValue)
        {
            if (!BrokerService.IsHex64(pair.Key))
            {
                throw BrokerException.State("broker state nonce entry is malformed");
            }

            if (!ProductionValues.TryStrictIntFromValue(pair.Value, out var expiry) || expiry < 0)
            {
                throw BrokerException.State("broker state nonce entry is malformed");
            }

            nonces[pair.Key] = expiry;
        }

        var rate = new Dictionary<string, List<long>>(StringComparer.Ordinal);
        foreach (var pair in fields["rate"].ObjectValue)
        {
            if (!BrokerService.IsValidToken(pair.Key))
            {
                throw BrokerException.State("broker state rate entry is malformed");
            }

            if (pair.Value.Kind != CanonKind.Array)
            {
                throw BrokerException.State("broker state rate entry is malformed");
            }

            var stamps = new List<long>();
            foreach (var item in pair.Value.ArrayValue)
            {
                if (!ProductionValues.TryStrictIntFromValue(item, out var stamp) || stamp < 0)
                {
                    throw BrokerException.State("broker state rate entry is malformed");
                }

                stamps.Add(stamp);
            }

            rate[pair.Key] = stamps;
        }

        return new BrokerStateData { Nonces = nonces, Rate = rate };
    }

    private bool TrySave(BrokerStateData data)
    {
        var temp = _path + ".tmp";
        try
        {
            var directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var bytes = SerializeState(data);
            using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                WriteAll.Sync(stream, bytes);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, _path, overwrite: true);
            ProductionCommon.FsyncDirectory(string.IsNullOrEmpty(directory) ? "." : directory);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(_path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch (Exception)
                {
                    // Permissions are best effort, matching the reference.
                }
            }

            return true;
        }
        catch (Exception)
        {
            try
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }
            catch (Exception)
            {
                // Best-effort temp cleanup.
            }

            return false;
        }
    }

    private sealed class BrokerStateData
    {
        public Dictionary<string, long> Nonces { get; init; } = new(StringComparer.Ordinal);

        public Dictionary<string, List<long>> Rate { get; init; } = new(StringComparer.Ordinal);
    }
}

/// <summary>Handles the ceremony broker operation.</summary>
public interface IBrokerCeremonyHandler
{
    /// <summary>
    /// Handles one ceremony request for <paramref name="callerId"/> with the
    /// signed body; throwing refuses the ceremony fail-closed.
    /// </summary>
    CanonValue Handle(string callerId, CanonValue body);
}

/// <summary>Configures <see cref="BrokerEngine"/>.</summary>
public sealed class BrokerEngineOptions
{
    /// <summary>Signed audit sink (required at construction).</summary>
    public IBrokerAuditSink? Audit { get; set; }

    /// <summary>Persistent nonce/rate state path (required).</summary>
    public string StatePath { get; set; } = string.Empty;

    /// <summary>Signer key id to provider mapping.</summary>
    public IDictionary<string, SignerProvider> Signers { get; set; } =
        new Dictionary<string, SignerProvider>(StringComparer.Ordinal);

    /// <summary>Optional ceremony handler.</summary>
    public IBrokerCeremonyHandler? CeremonyHandler { get; set; }

    /// <summary>Positive rate limit override.</summary>
    public long? RateLimit { get; set; }

    /// <summary>Positive rate window override.</summary>
    public long? RateWindow { get; set; }

    /// <summary>Positive max clock skew override.</summary>
    public long? MaxClockSkew { get; set; }

    /// <summary>Positive nonce TTL override.</summary>
    public long? NonceTtl { get; set; }

    /// <summary>Clock returning Unix seconds; defaults to the system clock.</summary>
    public Func<long>? Clock { get; set; }

    /// <summary>Optional metrics registry.</summary>
    public ProductionMetrics? Metrics { get; set; }
}

/// <summary>The transport-independent signed-request broker engine.</summary>
public sealed class BrokerEngine : IBrokerTlsRequestHandler
{
    private readonly HybridKeyPair _brokerKeypair;
    private readonly HybridPublicKey _public;
    private readonly Dictionary<string, CallerPolicy> _callers;
    private readonly IBrokerAuditSink _audit;
    private readonly BrokerState _state;
    private readonly Dictionary<string, SignerProvider> _signers;
    private readonly Dictionary<string, SignerBinding> _signerBindings;
    private readonly IBrokerCeremonyHandler? _ceremonyHandler;
    private readonly long _rateLimit;
    private readonly long _rateWindow;
    private readonly long _maxClockSkew;
    private readonly long _nonceTtl;
    private readonly Func<long> _clock;
    private readonly ProductionMetrics? _metrics;
    private readonly object _requestGate = new();

    /// <summary>Validates configuration and constructs a broker engine.</summary>
    public BrokerEngine(
        HybridKeyPair? brokerKeypair,
        IEnumerable<CallerPolicy>? callers,
        BrokerEngineOptions? options)
    {
        if (brokerKeypair is null)
        {
            throw BrokerException.Policy("broker keypair must be a HybridKeyPair");
        }

        if (options is null)
        {
            throw BrokerException.Policy("audit must be an AuditLog");
        }

        if (options.Audit is null)
        {
            throw BrokerException.Policy("audit must be an AuditLog");
        }

        _rateLimit = PositiveOption(options.RateLimit, BrokerService.DefaultRateLimit, "rate_limit");
        _rateWindow = PositiveOption(options.RateWindow, BrokerService.DefaultRateWindow, "rate_window");
        _maxClockSkew = PositiveOption(options.MaxClockSkew, BrokerService.DefaultClockSkew, "max_clock_skew");
        _nonceTtl = PositiveOption(options.NonceTtl, BrokerService.DefaultNonceTtl, "nonce_ttl");
        if (string.IsNullOrEmpty(options.StatePath))
        {
            throw BrokerException.Policy("state_path is required");
        }

        var callersMap = new Dictionary<string, CallerPolicy>(StringComparer.Ordinal);
        if (callers is not null)
        {
            foreach (var caller in callers)
            {
                if (caller is null)
                {
                    throw BrokerException.Policy("callers must be CallerPolicy objects");
                }

                if (callersMap.ContainsKey(caller.CallerId))
                {
                    throw BrokerException.Policy("duplicate caller_id");
                }

                callersMap[caller.CallerId] = caller;
            }
        }

        var signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal);
        if (options.Signers is not null)
        {
            foreach (var pair in options.Signers)
            {
                signers[pair.Key] = pair.Value;
            }
        }

        var signerBindings = new Dictionary<string, SignerBinding>(StringComparer.Ordinal);
        foreach (var pair in signers.OrderBy(item => item.Key, StringComparer.Ordinal))
        {
            var keyId = pair.Key;
            var signer = pair.Value;
            if (!BrokerService.IsValidToken(keyId))
            {
                throw BrokerException.Policy("signer key_id is invalid");
            }

            if (signer is null)
            {
                throw BrokerException.Policy("signer must implement SignerProvider");
            }

            var algorithm = SafeSignerAlgorithm(signer);
            if (!string.Equals(algorithm, BrokerService.SignAlgorithm, StringComparison.Ordinal))
            {
                throw BrokerException.Policy("signer algorithm is not supported");
            }

            var reference = SafeSignerKeyRef(signer);
            if (reference is null)
            {
                throw BrokerException.Policy("signer key reference is invalid");
            }

            if (!string.Equals(reference.KeyId, keyId, StringComparison.Ordinal))
            {
                throw BrokerException.Policy("signer key reference key_id does not match");
            }

            if (!string.Equals(SafeSignerKeyId(signer), keyId, StringComparison.Ordinal))
            {
                throw BrokerException.Policy("signer must match its key_id");
            }

            var publicKey = SafeSignerPublic(signer);
            signerBindings[keyId] = new SignerBinding
            {
                KeyId = keyId,
                Version = reference.Version,
                AlgorithmId = algorithm!,
                PublicKey = publicKey,
            };
        }

        _brokerKeypair = brokerKeypair;
        _public = brokerKeypair.Public;
        _callers = callersMap;
        _audit = options.Audit;
        _state = new BrokerState(options.StatePath);
        _signers = signers;
        _signerBindings = signerBindings;
        _ceremonyHandler = options.CeremonyHandler;
        _clock = options.Clock ?? SystemClockSeconds;
        _metrics = options.Metrics;
    }

    /// <summary>Returns the broker public key.</summary>
    public HybridPublicKey BrokerPublic => _public;

    /// <summary>Returns the pinned fingerprint for the broker public key.</summary>
    public string Fingerprint => BrokerService.KeyFingerprint(_public);

    /// <summary>Validates and handles one broker request mapping.</summary>
    public CanonValue HandleRequest(CanonValue request)
    {
        lock (_requestGate)
        {
            return HandleRequestLocked(request);
        }
    }

    private static long SystemClockSeconds() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    private static long PositiveOption(long? value, long fallback, string name)
    {
        if (!value.HasValue)
        {
            return fallback;
        }

        if (value.Value <= 0)
        {
            throw BrokerException.Policy($"{name} must be a positive int");
        }

        return value.Value;
    }

    private static string? SafeSignerAlgorithm(SignerProvider signer)
    {
        try
        {
            return signer.AlgorithmId;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? SafeSignerKeyId(SignerProvider signer)
    {
        try
        {
            return signer.KeyId;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static KeyRef? SafeSignerKeyRef(SignerProvider signer)
    {
        try
        {
            return signer.KeyRef;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static HybridPublicKey? SafeSignerPublic(SignerProvider signer)
    {
        try
        {
            return signer.Public;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static bool SafeSignerHealth(SignerProvider signer)
    {
        try
        {
            return signer.Health();
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static CanonValue? SafeSignerSign(SignerProvider signer, byte[] message)
    {
        try
        {
            return signer.Sign(message);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? TryPayloadDigest(CanonValue payload)
    {
        try
        {
            return ProductionCommon.PayloadDigest(payload);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private bool SignerBindingCurrent(string keyId, SignerProvider signer)
    {
        if (!_signerBindings.TryGetValue(keyId, out var binding))
        {
            return false;
        }

        if (binding.PublicKey is null)
        {
            return false;
        }

        if (!string.Equals(SafeSignerAlgorithm(signer), binding.AlgorithmId, StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.Equals(SafeSignerKeyId(signer), binding.KeyId, StringComparison.Ordinal))
        {
            return false;
        }

        var reference = SafeSignerKeyRef(signer);
        if (reference is null ||
            !string.Equals(reference.KeyId, binding.KeyId, StringComparison.Ordinal) ||
            !string.Equals(reference.Version, binding.Version, StringComparison.Ordinal))
        {
            return false;
        }

        var livePublic = SafeSignerPublic(signer);
        return BrokerService.SamePublic(livePublic, binding.PublicKey);
    }

    private HybridPublicKey? SignerPublicFor(string keyId) =>
        _signerBindings.TryGetValue(keyId, out var binding) ? binding.PublicKey : null;

    private static bool StatementBindsMessage(CanonValue? statement, HybridPublicKey? publicKey, byte[] message)
    {
        if (publicKey is null || statement is null || statement.Kind != CanonKind.Object)
        {
            return false;
        }

        if (!ProductionCommon.VerifySignedStatement(statement, publicKey, 0))
        {
            return false;
        }

        if (!statement.ObjectValue.TryGetValue("payload", out var payload) || payload.Kind != CanonKind.Object)
        {
            return false;
        }

        if (payload.ObjectValue.Count != 1 ||
            !payload.ObjectValue.TryGetValue("message_hex", out var value) ||
            value.Kind != CanonKind.String)
        {
            return false;
        }

        return string.Equals(value.StringValue, Bytes.BytesToHex(message), StringComparison.Ordinal);
    }

    private CanonValue Response(bool ok, CanonValue result, string errorText, string requestDigest)
    {
        var payload = CanonValue.Object(
            ("protocol", CanonValue.String(BrokerService.ProtocolId)),
            ("broker_version", CanonValue.String(BrokerService.Version)),
            ("request_digest", CanonValue.String(requestDigest)),
            ("ok", CanonValue.Bool(ok)),
            ("result", result),
            ("error", CanonValue.String(errorText)),
            ("created_at", CanonValue.Int(_clock())));
        try
        {
            return ProductionCommon.SignPayload(_brokerKeypair, payload, 0);
        }
        catch (CryptoException error)
        {
            throw BrokerException.Base(error.Message);
        }
    }

    private void AppendAudit(BrokerAuditEntry entry)
    {
        try
        {
            _ = _audit.Append(entry);
        }
        catch (BrokerException)
        {
            throw;
        }
        catch (Exception error)
        {
            throw BrokerException.Base(error.Message);
        }
    }

    private CanonValue Refuse(string reason, RefuseBase baseEntry)
    {
        var requestDigest = SanitizeDigest(baseEntry.RequestDigest);
        AppendAudit(new BrokerAuditEntry
        {
            RecordType = "policy_refusal",
            Caller = baseEntry.Caller,
            Operation = baseEntry.Operation,
            KeyId = baseEntry.KeyId,
            Algorithm = baseEntry.Algorithm,
            RequestDigest = requestDigest,
            Outcome = "refused",
            MessageDigest = baseEntry.MessageDigest,
        });
        if (_metrics is not null)
        {
            var lower = reason.ToLowerInvariant();
            string label;
            if (lower.Contains("rate limit", StringComparison.Ordinal))
            {
                label = "rate_limit";
            }
            else if (Array.IndexOf(BrokerService.BadAuthReasons, reason) >= 0)
            {
                label = "bad_auth";
            }
            else
            {
                label = "bad_policy";
            }

            try
            {
                _metrics.Inc("broker_refusals_total", 1, label);
                if (label == "rate_limit")
                {
                    _metrics.Inc("broker_rate_limit_hits_total", 1, label);
                }
            }
            catch (MetricsException)
            {
                // Metrics failures never block a refusal response.
            }
        }

        return Response(false, CanonValue.Object(), reason, requestDigest);
    }

    private void AuditAuthorized(string recordType, RefuseBase baseEntry, string messageDigest)
    {
        AppendAudit(new BrokerAuditEntry
        {
            RecordType = recordType,
            Caller = baseEntry.Caller,
            Operation = baseEntry.Operation,
            KeyId = baseEntry.KeyId,
            Algorithm = baseEntry.Algorithm,
            RequestDigest = baseEntry.RequestDigest ?? string.Empty,
            Outcome = "authorized",
            MessageDigest = messageDigest,
        });
    }

    private CanonValue HandleRequestLocked(CanonValue? request)
    {
        var now = _clock();
        if (!BrokerService.HasExactKeys(request, BrokerService.StatementKeys) || request is null)
        {
            return Refuse("malformed request", RefuseBase.Default());
        }

        if (!request.ObjectValue.TryGetValue("payload", out var payload) || payload.Kind != CanonKind.Object)
        {
            return Refuse("malformed request payload", RefuseBase.Default());
        }

        var requestDigest = TryPayloadDigest(payload);
        var baseEntry = RefuseBase.FromPayload(payload, requestDigest);
        if (!BrokerService.TryGetString(payload, "caller_id", out var callerText) ||
            !BrokerService.IsValidToken(callerText))
        {
            return Refuse("malformed request payload", baseEntry);
        }

        if (!_callers.TryGetValue(callerText, out var policy))
        {
            return Refuse("unknown caller", baseEntry);
        }

        if (!ProductionCommon.VerifySignedStatement(request, policy.PublicKey, 0))
        {
            return Refuse("invalid request signature", baseEntry);
        }

        if (!BrokerService.HasExactKeys(payload, BrokerService.RequestPayloadKeys))
        {
            return Refuse("malformed request payload", baseEntry);
        }

        if (!BrokerService.TryGetString(payload, "protocol", out var protocol) ||
            !string.Equals(protocol, BrokerService.ProtocolId, StringComparison.Ordinal))
        {
            return Refuse("protocol mismatch", baseEntry);
        }

        if (!BrokerService.TryGetString(payload, "operation", out var operation) ||
            !BrokerService.ContainsString(policy.Operations, operation) ||
            !BrokerService.IsBrokerOperation(operation))
        {
            return Refuse("operation not allowed", baseEntry);
        }

        if (!BrokerService.TryGetString(payload, "algorithm", out var algorithm) ||
            !BrokerService.ContainsString(policy.Algorithms, algorithm) ||
            !string.Equals(algorithm, BrokerService.SignAlgorithm, StringComparison.Ordinal))
        {
            return Refuse("algorithm not allowed", baseEntry);
        }

        if (!BrokerService.TryGetString(payload, "key_id", out var keyId) ||
            !BrokerService.IsValidToken(keyId))
        {
            return Refuse("invalid key id", baseEntry);
        }

        if (!BrokerService.TryGetString(payload, "nonce", out var nonceValue) ||
            !BrokerService.IsHex64(nonceValue))
        {
            return Refuse("nonce must be 64 lowercase hex characters", baseEntry);
        }

        if (!payload.ObjectValue.TryGetValue("created_at", out var createdAtValue) ||
            !ProductionValues.TryStrictIntFromValue(createdAtValue, out var createdAt))
        {
            return Refuse("invalid request timestamp", baseEntry);
        }

        var difference = (Int128)now - (Int128)createdAt;
        var skew = difference < 0 ? (UInt128)(-difference) : (UInt128)difference;
        if (_metrics is not null)
        {
            var bounded = skew > (UInt128)ProductionMetrics.MaxAbsValue
                ? ProductionMetrics.MaxAbsValue
                : (long)skew;
            try
            {
                _metrics.SetValue("clock_skew_seconds", bounded);
            }
            catch (MetricsException)
            {
                // Metrics failures never block request handling.
            }
        }

        if (skew > (UInt128)_maxClockSkew)
        {
            return Refuse("stale request", baseEntry);
        }

        if (!payload.ObjectValue.TryGetValue("body", out var body) || body.Kind != CanonKind.Object)
        {
            return Refuse("request body must be an object", baseEntry);
        }

        byte[] bodyBytes;
        try
        {
            bodyBytes = Canon.CanonicalBytes(body);
        }
        catch (Exception)
        {
            return Refuse("request body is not canonicalizable", baseEntry);
        }

        if (bodyBytes.Length > BrokerService.MaxBodyBytes)
        {
            return Refuse("request body too large", baseEntry);
        }

        var bodyDigest = EraKdf.Sha256Hex(bodyBytes);
        if (!BrokerService.TryGetString(payload, "body_digest", out var claimedBodyDigest) ||
            !Bytes.ConstantTimeEqual(Bytes.Utf8(claimedBodyDigest), Bytes.Utf8(bodyDigest)))
        {
            return Refuse("body digest mismatch", baseEntry);
        }

        if (requestDigest is null)
        {
            return Refuse("malformed request payload", baseEntry);
        }

        baseEntry.RequestDigest = requestDigest;
        SignerProvider? signer = null;
        byte[]? message = null;
        var messageDigest = string.Empty;
        if (string.Equals(operation, "public_key", StringComparison.Ordinal) ||
            string.Equals(operation, "sign", StringComparison.Ordinal))
        {
            if (!_signers.TryGetValue(keyId, out var found) || found is null)
            {
                return Refuse("unknown key", baseEntry);
            }

            signer = found;
            if (!BrokerService.ContainsString(policy.KeyIds, keyId))
            {
                return Refuse("key not allowed", baseEntry);
            }

            if (string.Equals(operation, "sign", StringComparison.Ordinal))
            {
                if (!BrokerService.HasExactKeys(body, "message_hex") ||
                    !BrokerService.TryGetString(body, "message_hex", out var messageHex))
                {
                    return Refuse("invalid sign body", baseEntry);
                }

                if (messageHex.Length == 0 ||
                    messageHex.Length % 2 != 0 ||
                    !IsLowerHex(messageHex))
                {
                    return Refuse("invalid sign body", baseEntry);
                }

                byte[] decoded;
                try
                {
                    decoded = Bytes.HexToBytes(messageHex);
                }
                catch (BytesException)
                {
                    return Refuse("invalid sign body", baseEntry);
                }

                messageDigest = EraKdf.Sha256Hex(decoded);
                message = decoded;
            }
        }
        else if (string.Equals(operation, "ceremony", StringComparison.Ordinal) && _ceremonyHandler is null)
        {
            return Refuse("ceremony unavailable", baseEntry);
        }

        var stateResult = _state.CheckAndRecord(new BrokerStateCheckArgs
        {
            CallerId = callerText,
            Nonce = nonceValue,
            Now = now,
            Limit = _rateLimit,
            Window = _rateWindow,
            NonceTtl = _nonceTtl,
        });
        if (!string.IsNullOrEmpty(stateResult))
        {
            return Refuse(stateResult, baseEntry);
        }

        if (signer is not null)
        {
            if (!SignerBindingCurrent(keyId, signer))
            {
                return Refuse("sign provider binding changed", baseEntry);
            }

            if (!SafeSignerHealth(signer))
            {
                return Refuse("sign provider unavailable", baseEntry);
            }
        }

        switch (operation)
        {
            case "health":
            {
                AuditAuthorized("capability_request", baseEntry, string.Empty);
                var result = CanonValue.Object(
                    ("status", CanonValue.String("ok")),
                    ("broker_version", CanonValue.String(BrokerService.Version)));
                return Response(true, result, string.Empty, requestDigest);
            }
            case "public_key":
            {
                if (signer is null)
                {
                    return Refuse("unknown key", baseEntry);
                }

                var publicKey = SignerPublicFor(keyId);
                if (publicKey is null)
                {
                    return Refuse("sign provider unavailable", baseEntry);
                }

                AuditAuthorized("public_key", baseEntry, string.Empty);
                var result = CanonValue.Object(
                    ("key_id", CanonValue.String(keyId)),
                    ("algorithm", CanonValue.String(algorithm)),
                    ("public_key", publicKey.ToCanon()));
                return Response(true, result, string.Empty, requestDigest);
            }
            case "sign":
            {
                if (signer is null || message is null)
                {
                    return Refuse("unknown key", baseEntry);
                }

                var statement = SafeSignerSign(signer, message);
                if (statement is null)
                {
                    return Refuse("sign provider failed", baseEntry.WithMessageDigest(messageDigest));
                }

                if (!SignerBindingCurrent(keyId, signer))
                {
                    return Refuse("sign provider binding changed", baseEntry.WithMessageDigest(messageDigest));
                }

                var publicKey = SignerPublicFor(keyId);
                if (!StatementBindsMessage(statement, publicKey, message))
                {
                    return Refuse(
                        "sign provider returned invalid statement",
                        baseEntry.WithMessageDigest(messageDigest));
                }

                AuditAuthorized("sign", baseEntry, messageDigest);
                var result = CanonValue.Object(
                    ("key_id", CanonValue.String(keyId)),
                    ("algorithm", CanonValue.String(algorithm)),
                    ("statement", statement));
                return Response(true, result, string.Empty, requestDigest);
            }
            case "ceremony":
            {
                AuditAuthorized("ceremony_request", baseEntry, string.Empty);
                var handler = _ceremonyHandler;
                if (handler is null)
                {
                    return Refuse("ceremony unavailable", baseEntry);
                }

                CanonValue result;
                try
                {
                    result = handler.Handle(callerText, body);
                }
                catch (Exception)
                {
                    return Refuse("ceremony refused", baseEntry);
                }

                if (result is null || result.Kind != CanonKind.Object)
                {
                    return Refuse("ceremony result is invalid", baseEntry);
                }

                return Response(true, result, string.Empty, requestDigest);
            }
            default:
                return Refuse("operation not allowed", baseEntry);
        }
    }

    /// <summary>Validates and handles one decoded broker request value.</summary>
    CanonValue IBrokerTlsRequestHandler.HandleRequest(CanonValue request) => HandleRequest(request);

    private static bool IsLowerHex(string text)
    {
        foreach (var c in text)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static string SanitizeToken(CanonValue payload, string key)
    {
        if (payload.ObjectValue.TryGetValue(key, out var value) &&
            value.Kind == CanonKind.String &&
            BrokerService.IsValidToken(value.StringValue))
        {
            return value.StringValue;
        }

        return "unknown";
    }

    private static string SanitizeDigest(string? digest)
    {
        if (digest is not null && BrokerService.IsHex64(digest))
        {
            return digest;
        }

        return EraKdf.Sha256Hex(Bytes.Utf8("malformed-request"));
    }

    private sealed class SignerBinding
    {
        public required string KeyId { get; init; }

        public required string Version { get; init; }

        public required string AlgorithmId { get; init; }

        public HybridPublicKey? PublicKey { get; init; }
    }

    private sealed class RefuseBase
    {
        public string Caller { get; init; } = "unknown";

        public string Operation { get; init; } = "unknown";

        public string KeyId { get; init; } = "unknown";

        public string Algorithm { get; init; } = "unknown";

        public string? RequestDigest { get; set; }

        public string MessageDigest { get; init; } = string.Empty;

        public static RefuseBase Default() => new();

        public static RefuseBase FromPayload(CanonValue payload, string? requestDigest) => new()
        {
            Caller = SanitizeToken(payload, "caller_id"),
            Operation = SanitizeToken(payload, "operation"),
            KeyId = SanitizeToken(payload, "key_id"),
            Algorithm = SanitizeToken(payload, "algorithm"),
            RequestDigest = requestDigest,
            MessageDigest = string.Empty,
        };

        public RefuseBase WithMessageDigest(string messageDigest) => new()
        {
            Caller = Caller,
            Operation = Operation,
            KeyId = KeyId,
            Algorithm = Algorithm,
            RequestDigest = RequestDigest,
            MessageDigest = messageDigest,
        };
    }
}

/// <summary>Platform and peer-credential helpers for the Unix socket broker transport.</summary>
public static class BrokerPlatform
{
    /// <summary>Platform refusal when AF_UNIX is unavailable.</summary>
    public const string AfUnixUnavailable = "AF_UNIX is unavailable on this platform";

    /// <summary>Refusal when peer credentials cannot gate an allowlist.</summary>
    public const string SoPeerCredUnavailable =
        "allowed_uids requires SO_PEERCRED, which is unavailable on this platform; refusing to start";

    /// <summary>Returns the platform refusal for the Unix socket transport, if any.</summary>
    public static BrokerException? SocketPlatformError()
    {
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            return null;
        }

        return BrokerException.Base(AfUnixUnavailable);
    }

    /// <summary>Reports whether SO_PEERCRED peer credential checks are available.</summary>
    public static bool PeerCredentialsSupported() => OperatingSystem.IsLinux();

    /// <summary>Returns the current effective UID when the platform exposes one.</summary>
    public static long? CurrentUid()
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            foreach (var line in File.ReadLines("/proc/self/status"))
            {
                if (!line.StartsWith("Uid:", StringComparison.Ordinal))
                {
                    continue;
                }

                var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 3 &&
                    long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var euid))
                {
                    return euid;
                }
            }
        }
        catch (Exception)
        {
            // Unreadable procfs fails closed.
        }

        return null;
    }

    /// <summary>
    /// Checks socket path ownership against the current effective UID. Windows
    /// has no UID ownership model and returns true (AF_UNIX paths are not
    /// filesystem entries there); other POSIX hosts fail closed because the
    /// managed runtime exposes no owner UID without P/Invoke.
    /// </summary>
    public static bool PathOwnedByCurrentUser(string? path)
    {
        _ = path;
        if (OperatingSystem.IsWindows())
        {
            return true;
        }

        return false;
    }

    /// <summary>Decodes a Linux <c>SO_PEERCRED</c> <c>ucred</c> payload into its unsigned uid.</summary>
    internal static long DecodePeerUid(ReadOnlySpan<byte> raw) =>
        BitConverter.ToUInt32(raw.Slice(4, 4));

    /// <summary>Checks whether the peer of a Unix socket connection is allowed by <paramref name="allowedUids"/>.</summary>
    public static bool PeerAllowed(Socket connection, HashSet<long>? allowedUids)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (allowedUids is null)
        {
            return true;
        }

        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        try
        {
            Span<byte> raw = stackalloc byte[12];
            var length = connection.GetRawSocketOption(1, 17, raw);
            if (length < 12)
            {
                return false;
            }

            var uid = DecodePeerUid(raw);
            return allowedUids.Contains(uid);
        }
        catch (Exception)
        {
            return false;
        }
    }
}

/// <summary>Configures <see cref="BrokerUnixServer"/>.</summary>
public sealed class BrokerUnixServerOptions
{
    /// <summary>Allowed peer UIDs; <c>null</c> disables the peer check.</summary>
    public HashSet<long>? AllowedUids { get; set; }

    /// <summary>Socket permission bits (owner read/write only, default <c>0600</c>).</summary>
    public long? Mode { get; set; }

    /// <summary>Maximum framed request bytes (default 65536).</summary>
    public long? MaxRequestBytes { get; set; }

    /// <summary>Per-connection deadline seconds (default 10.0).</summary>
    public double? MaxConnectionSeconds { get; set; }

    /// <summary>Maximum concurrent connections (default 32).</summary>
    public long? MaxConnections { get; set; }

    /// <summary>Accepted for parity with the reference options; unused by the server.</summary>
    public Func<long>? Clock { get; set; }
}

/// <summary>
/// Unix-domain socket broker transport. Binds an AF_UNIX socket, enforces the
/// connection cap, per-connection deadlines and (where the platform exposes
/// SO_PEERCRED) the peer UID allowlist, and serves newline-framed canonical
/// broker requests through the engine.
/// </summary>
public sealed class BrokerUnixServer : IDisposable
{
    private const double MaxTimeoutSeconds = 31_536_000.0;

    private readonly object _gate = new();
    private readonly object _connectionsGate = new();
    private readonly BrokerEngine _engine;
    private readonly string _path;
    private readonly int _mode;
    private readonly int _maxRequestBytes;
    private readonly double _maxConnectionSeconds;
    private readonly int _maxConnections;
    private readonly HashSet<long>? _allowedUids;
    private readonly Dictionary<long, Socket> _connections = new();
    private long _nextId = 1;
    private Socket? _listener;
    private Thread? _acceptThread;
    private bool _started;
    private bool _disposed;
    private volatile bool _closed;
    private ProductionMetrics? _metrics;

    /// <summary>Validates configuration and constructs a broker server.</summary>
    public BrokerUnixServer(BrokerEngine? engine, string socketPath, BrokerUnixServerOptions? options = null)
    {
        options ??= new BrokerUnixServerOptions();
        var platformError = BrokerPlatform.SocketPlatformError();
        if (platformError is not null)
        {
            throw platformError;
        }

        if (engine is null)
        {
            throw BrokerException.Policy("engine must be a BrokerEngine");
        }

        if (options.AllowedUids is not null && !BrokerPlatform.PeerCredentialsSupported())
        {
            throw BrokerException.Policy(BrokerPlatform.SoPeerCredUnavailable);
        }

        var maxConnectionSeconds = 10.0;
        if (options.MaxConnectionSeconds.HasValue)
        {
            var value = options.MaxConnectionSeconds.Value;
            if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
            {
                throw BrokerException.Policy("max_connection_seconds must be positive");
            }

            if (value > MaxTimeoutSeconds)
            {
                throw BrokerException.Policy("max_connection_seconds must not exceed 31536000 seconds");
            }

            maxConnectionSeconds = value;
        }

        var maxConnections = 32;
        if (options.MaxConnections.HasValue)
        {
            var value = options.MaxConnections.Value;
            if (value <= 0)
            {
                throw BrokerException.Policy("max_connections must be a positive int");
            }

            maxConnections = value > int.MaxValue ? int.MaxValue : (int)value;
        }

        const long defaultMode = 0x180; // 0600 owner read/write only
        var mode = (int)defaultMode;
        if (options.Mode.HasValue)
        {
            var value = options.Mode.Value;
            if (value < 0 || (value & ~defaultMode) != 0)
            {
                throw BrokerException.Policy("mode must permit owner read/write only");
            }

            mode = (int)value;
        }

        var maxRequestBytes = BrokerService.MaxRequestBytes;
        if (options.MaxRequestBytes.HasValue)
        {
            var value = options.MaxRequestBytes.Value;
            if (value <= 0 || value > BrokerService.MaxRequestBytes)
            {
                throw BrokerException.Policy("max_request_bytes is out of range");
            }

            maxRequestBytes = (int)value;
        }

        _engine = engine;
        _path = socketPath;
        _mode = mode;
        _maxRequestBytes = maxRequestBytes;
        _maxConnectionSeconds = maxConnectionSeconds;
        _maxConnections = maxConnections;
        _allowedUids = options.AllowedUids is null ? null : new HashSet<long>(options.AllowedUids);
    }

    /// <summary>Sets the metrics registry exposed for the optional metrics endpoint.</summary>
    public void SetMetrics(ProductionMetrics metrics)
    {
        ArgumentNullException.ThrowIfNull(metrics);
        _metrics = metrics;
    }

    /// <summary>Returns the attached metrics registry.</summary>
    public ProductionMetrics? Metrics => _metrics;

    /// <summary>Returns the number of client connections currently tracked by the server.</summary>
    public int ActiveConnections
    {
        get
        {
            lock (_connectionsGate)
            {
                return _connections.Count;
            }
        }
    }

    /// <summary>Removes a stale socket, binds the socket path and begins accepting.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_started)
            {
                throw BrokerException.Base("broker server already started");
            }

            _closed = false;
            var listener = CreateListener();
            _listener = listener;
            _started = true;
            var thread = new Thread(() => AcceptLoop(listener))
            {
                IsBackground = true,
                Name = "broker-unix-accept",
            };
            _acceptThread = thread;
            thread.Start();
        }
    }

    /// <summary>Closes the listener and active connections and removes the socket.</summary>
    public void Stop()
    {
        Socket? listener;
        Thread? acceptThread;
        bool wasStarted;
        lock (_gate)
        {
            listener = _listener;
            acceptThread = _acceptThread;
            wasStarted = _started;
            _listener = null;
            _acceptThread = null;
            _started = false;
        }

        _closed = true;
        if (listener is not null)
        {
            try
            {
                listener.Close();
            }
            catch (Exception)
            {
                // Listener already closed.
            }
        }

        if (acceptThread is not null)
        {
            try
            {
                acceptThread.Join();
            }
            catch (Exception)
            {
                // Accept thread already stopped.
            }
        }

        lock (_connectionsGate)
        {
            foreach (var connection in _connections.Values)
            {
                try
                {
                    connection.Shutdown(SocketShutdown.Both);
                }
                catch (Exception)
                {
                    // Connection already shut down.
                }

                try
                {
                    connection.Close();
                }
                catch (Exception)
                {
                    // Connection already closed.
                }
            }
        }

        var deadline = DateTime.UtcNow.AddSeconds(_maxConnectionSeconds + 1.0);
        while (DateTime.UtcNow < deadline)
        {
            lock (_connectionsGate)
            {
                if (_connections.Count == 0)
                {
                    break;
                }
            }

            Thread.Sleep(5);
        }

        lock (_connectionsGate)
        {
            _connections.Clear();
        }

        if (wasStarted && ExistsPath(_path))
        {
            try
            {
                File.Delete(_path);
            }
            catch (Exception)
            {
                // Best-effort socket cleanup.
            }
        }
    }

    /// <summary>Stops the server and removes the socket path.</summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
    }

    private static bool ExistsPath(string path) => File.Exists(path) || Directory.Exists(path);

    private static bool IsUnixSocketPath(string path)
    {
        if (!ExistsPath(path))
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            // Windows keeps AF_UNIX names out of the filesystem namespace, so
            // any filesystem entry at the path is not a socket.
            return false;
        }

        if (OperatingSystem.IsLinux())
        {
            try
            {
                foreach (var line in File.ReadLines("/proc/net/unix"))
                {
                    var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 0 && string.Equals(parts[^1], path, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
            catch (Exception)
            {
                // Fall through to the fail-closed answer.
            }

            return false;
        }

        return true;
    }

    private Socket CreateListener()
    {
        if (ExistsPath(_path))
        {
            if (!IsUnixSocketPath(_path))
            {
                throw BrokerException.Base("broker socket path exists and is not a socket");
            }

            if (!BrokerPlatform.PathOwnedByCurrentUser(_path))
            {
                throw BrokerException.Base("broker socket path is owned by another account");
            }

            try
            {
                File.Delete(_path);
            }
            catch (Exception)
            {
                throw BrokerException.Base("stale broker socket could not be removed");
            }
        }

        var parent = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(parent))
        {
            try
            {
                Directory.CreateDirectory(parent);
            }
            catch (Exception)
            {
                throw BrokerException.Base("broker listener failed");
            }
        }

        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            listener.Bind(new UnixDomainSocketEndPoint(_path));
            listener.Listen(8);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(_path, (UnixFileMode)_mode);
                }
                catch (Exception)
                {
                    // Socket permissions are best effort, matching the reference.
                }
            }

            listener.Blocking = false;
            return listener;
        }
        catch (Exception)
        {
            try
            {
                listener.Close();
            }
            catch (Exception)
            {
                // Listener already closed.
            }

            if (!OperatingSystem.IsWindows() && ExistsPath(_path))
            {
                try
                {
                    File.Delete(_path);
                }
                catch (Exception)
                {
                    // Best-effort cleanup.
                }
            }

            throw BrokerException.Base("broker listener failed");
        }
    }

    private void AcceptLoop(Socket listener)
    {
        while (!_closed)
        {
            Socket connection;
            try
            {
                connection = listener.Accept();
            }
            catch (SocketException error)
            {
                if (_closed)
                {
                    break;
                }

                if (error.SocketErrorCode == SocketError.WouldBlock ||
                    error.SocketErrorCode == SocketError.Interrupted)
                {
                    Thread.Sleep(10);
                    continue;
                }

                Thread.Sleep(10);
                continue;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception)
            {
                if (_closed)
                {
                    break;
                }

                Thread.Sleep(10);
                continue;
            }

            if (_closed)
            {
                SafeClose(connection);
                break;
            }

            long id;
            bool admitted;
            lock (_connectionsGate)
            {
                admitted = !_closed && _connections.Count < _maxConnections;
                id = _nextId;
                _nextId++;
                if (admitted)
                {
                    _connections[id] = connection;
                }
            }

            if (!admitted)
            {
                SafeClose(connection);
                continue;
            }

            var worker = new Thread(() => HandleConnection(connection, id))
            {
                IsBackground = true,
                Name = $"broker-unix-conn-{id}",
            };
            try
            {
                worker.Start();
            }
            catch (Exception)
            {
                lock (_connectionsGate)
                {
                    _connections.Remove(id);
                }

                SafeClose(connection);
            }
        }
    }

    private void HandleConnection(Socket connection, long id)
    {
        try
        {
            connection.Blocking = true;
            var deadline = DateTime.UtcNow.AddSeconds(_maxConnectionSeconds);
            if (!BrokerPlatform.PeerAllowed(connection, _allowedUids))
            {
                return;
            }

            var data = ReadLine(connection, deadline, _maxRequestBytes);
            if (data is null)
            {
                return;
            }

            var newline = Array.IndexOf(data, (byte)0x0a);
            var line = newline >= 0 ? data.AsSpan(0, newline) : data.AsSpan();
            if (line.Length == 0)
            {
                return;
            }

            string text;
            try
            {
                text = new UTF8Encoding(false, true).GetString(line);
            }
            catch (DecoderFallbackException)
            {
                return;
            }

            CanonValue request;
            try
            {
                request = BrokerService.ParseJsonValue(text);
            }
            catch (Exception)
            {
                return;
            }

            CanonValue response;
            try
            {
                response = _engine.HandleRequest(request);
            }
            catch (Exception)
            {
                return;
            }

            if (response is null || response.Kind != CanonKind.Object)
            {
                return;
            }

            byte[] payload;
            try
            {
                payload = Canon.CanonicalBytes(response);
            }
            catch (Exception)
            {
                return;
            }

            var output = new byte[payload.Length + 1];
            payload.CopyTo(output, 0);
            output[^1] = 0x0a;
            var now = DateTime.UtcNow;
            if (now >= deadline)
            {
                return;
            }

            var remaining = deadline - now;
            var timeout = (int)Math.Min(int.MaxValue, Math.Max(1.0, Math.Ceiling(remaining.TotalMilliseconds)));
            try
            {
                connection.SendTimeout = timeout;
            }
            catch (Exception)
            {
                return;
            }

            var offset = 0;
            while (offset < output.Length)
            {
                try
                {
                    var sent = connection.Send(output, offset, output.Length - offset, SocketFlags.None);
                    if (sent <= 0)
                    {
                        return;
                    }

                    offset += sent;
                }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.Interrupted)
                {
                    // Retry interrupted sends.
                }
                catch (Exception)
                {
                    return;
                }
            }
        }
        catch (Exception)
        {
            // Connection failures close the connection without a response.
        }
        finally
        {
            lock (_connectionsGate)
            {
                _connections.Remove(id);
            }

            SafeClose(connection);
        }
    }

    private static byte[]? ReadLine(Socket connection, DateTime deadline, int maxRequestBytes)
    {
        var data = new List<byte>();
        var buffer = new byte[4096];
        while (true)
        {
            var now = DateTime.UtcNow;
            if (now >= deadline)
            {
                return null;
            }

            var remaining = deadline - now;
            var timeout = (int)Math.Min(int.MaxValue, Math.Max(1.0, Math.Ceiling(remaining.TotalMilliseconds)));
            try
            {
                connection.ReceiveTimeout = timeout;
            }
            catch (Exception)
            {
                return null;
            }

            int count;
            try
            {
                count = connection.Receive(buffer, 0, buffer.Length, SocketFlags.None);
            }
            catch (SocketException error) when (error.SocketErrorCode == SocketError.Interrupted)
            {
                continue;
            }
            catch (Exception)
            {
                return null;
            }

            if (count == 0)
            {
                if (data.Count == 0 || data.Count > maxRequestBytes)
                {
                    return null;
                }

                return data.ToArray();
            }

            for (var i = 0; i < count; i++)
            {
                data.Add(buffer[i]);
            }

            var sawNewline = Array.IndexOf(buffer, (byte)0x0a, 0, count) >= 0;
            if (sawNewline)
            {
                return data.Count > maxRequestBytes ? null : data.ToArray();
            }

            if (data.Count > maxRequestBytes)
            {
                return null;
            }
        }
    }

    private static void SafeClose(Socket socket)
    {
        try
        {
            socket.Close();
        }
        catch (Exception)
        {
            // Socket already closed.
        }
    }
}
