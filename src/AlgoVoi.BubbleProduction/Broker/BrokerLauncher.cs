using System.Globalization;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Broker;

/// <summary>Raised for broker launcher configuration or startup refusals.</summary>
public class LauncherException : Exception
{
    /// <summary>Constructs a launcher refusal.</summary>
    public LauncherException(string message) : base(message)
    {
    }
}

/// <summary>
/// Startup failure classification: launcher configuration refusals exit with
/// code 2, all other startup failures exit with code 3.
/// </summary>
public sealed class BrokerStartupException : Exception
{
    private BrokerStartupException(bool isLauncher, string message) : base(message)
    {
        IsLauncher = isLauncher;
    }

    /// <summary>Reports whether this failure is a launcher configuration refusal.</summary>
    public bool IsLauncher { get; }

    /// <summary>Wraps a launcher refusal (exit code 2).</summary>
    public static BrokerStartupException Launcher(LauncherException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new BrokerStartupException(true, error.Message);
    }

    /// <summary>Constructs a non-launcher startup failure (exit code 3).</summary>
    public static BrokerStartupException Other(string message) => new(false, message);
}

/// <summary>The parsed broker launcher configuration.</summary>
public sealed class BrokerConfig
{
    /// <summary>Owner-only hybrid key seed file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Persistent broker nonce/rate state path.</summary>
    public string StatePath { get; set; } = string.Empty;

    /// <summary>Audit log path.</summary>
    public string AuditPath { get; set; } = string.Empty;

    /// <summary>Unix-domain socket path.</summary>
    public string SocketPath { get; set; } = string.Empty;

    /// <summary>Allowed peer UID.</summary>
    public long AllowedUid { get; set; }

    /// <summary>Callers policy file.</summary>
    public string CallersFile { get; set; } = string.Empty;

    /// <summary>Witness host (normalized IP literal or hostname).</summary>
    public string WitnessHost { get; set; } = string.Empty;

    /// <summary>Witness TLS port.</summary>
    public long WitnessPort { get; set; }

    /// <summary>Witness TLS server name.</summary>
    public string WitnessServerName { get; set; } = string.Empty;

    /// <summary>Witness CA bundle file.</summary>
    public string WitnessCaFile { get; set; } = string.Empty;

    /// <summary>Broker client certificate file.</summary>
    public string WitnessCertfile { get; set; } = string.Empty;

    /// <summary>Broker client private key file.</summary>
    public string WitnessKeyfile { get; set; } = string.Empty;

    /// <summary>Pinned witness anchor public key file.</summary>
    public string WitnessAnchorFile { get; set; } = string.Empty;

    /// <summary>Caller id presented to the witness.</summary>
    public string CallerId { get; set; } = "bubble-broker";

    /// <summary>Maximum framed request bytes.</summary>
    public long MaxRequestBytes { get; set; } = 65_536;

    /// <summary>Whether the launcher requires memory locking.</summary>
    public bool Memlock { get; set; } = true;

    /// <summary>Optional metrics HTTP host.</summary>
    public string MetricsHost { get; set; } = string.Empty;

    /// <summary>Optional metrics HTTP port.</summary>
    public long MetricsPort { get; set; }

    /// <summary>Redacted representation; never exposes paths or key material.</summary>
    public override string ToString() => "BrokerConfig(<paths, key material and environment hidden>)";
}

/// <summary>
/// Runtime dependencies not wired into this launcher wave: the witness client
/// and the signed audit log that anchors through it.
/// </summary>
public interface IBrokerAuditRuntime
{
    /// <summary>
    /// Builds the signed audit sink for <paramref name="config"/> anchored by
    /// the witness client configured from the witness fields.
    /// </summary>
    IBrokerAuditSink BuildAudit(
        BrokerConfig config,
        HybridKeyPair keypair,
        HybridPublicKey anchorPublic,
        ProductionMetrics metrics);

    /// <summary>Blocks until shutdown is requested by the host (SIGTERM/SIGINT).</summary>
    void WaitForShutdown();
}

/// <summary>Reference broker launcher configuration helpers.</summary>
public static class BrokerLauncher
{
    /// <summary>Mandatory broker launcher environment keys.</summary>
    public static readonly string[] RequiredEnv =
    [
        "BUBBLE_BROKER_KEY_FILE",
        "BUBBLE_BROKER_STATE",
        "BUBBLE_BROKER_AUDIT",
        "BUBBLE_BROKER_SOCKET",
        "BUBBLE_BROKER_ALLOWED_UID",
        "BUBBLE_BROKER_CALLERS_FILE",
        "BUBBLE_WITNESS_ENDPOINT",
        "BUBBLE_WITNESS_CA_FILE",
        "BUBBLE_WITNESS_CERTFILE",
        "BUBBLE_WITNESS_KEYFILE",
        "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE",
    ];

    private static readonly string[] CallerEntryKeys =
    [
        "caller_id",
        "classical_public_hex",
        "pqc_public_hex",
        "operations",
        "algorithms",
        "key_ids",
    ];

    private const string AnchorSchema = "bubble-production-anchor-public-v1";
    private const string CallersSchema = "bubble-production-callers-v1";

    /// <summary>Validates launcher environment configuration from a JSON value.</summary>
    public static BrokerConfig ParseBrokerConfigValue(CanonValue? environ)
    {
        if (environ is null || environ.Kind != CanonKind.Object)
        {
            throw new LauncherException("environment must be a mapping");
        }

        return ParseBrokerConfig(environ);
    }

    /// <summary>Validates launcher environment configuration.</summary>
    public static BrokerConfig ParseBrokerConfig(CanonValue? environ)
    {
        if (environ is null || environ.Kind != CanonKind.Object)
        {
            throw new LauncherException("environment must be a mapping");
        }

        var fields = environ.ObjectValue;
        foreach (var name in RequiredEnv)
        {
            if (!BrokerService.TryGetString(environ, name, out var value) || string.IsNullOrWhiteSpace(value))
            {
                throw new LauncherException($"missing configuration: {name}");
            }
        }

        foreach (var pair in fields)
        {
            if ((pair.Key.StartsWith("BUBBLE_BROKER_PKCS11_", StringComparison.Ordinal) ||
                 string.Equals(pair.Key, "BUBBLE_BROKER_SIGNER_BACKEND", StringComparison.Ordinal)) &&
                pair.Value.Kind == CanonKind.String &&
                !string.IsNullOrWhiteSpace(pair.Value.StringValue))
            {
                throw new LauncherException("signer backend configuration is not wired in this launcher");
            }
        }

        if (!fields.TryGetValue("BUBBLE_BROKER_ALLOWED_UID", out var uidRaw) ||
            !ParsePyIntValue(uidRaw, out var uid))
        {
            throw new LauncherException("invalid numeric configuration");
        }

        long maxBytes;
        if (fields.TryGetValue("BUBBLE_BROKER_MAX_REQUEST_BYTES", out var maxRaw) &&
            maxRaw.Kind != CanonKind.Null)
        {
            if (!ParsePyIntValue(maxRaw, out maxBytes))
            {
                throw new LauncherException("invalid numeric configuration");
            }
        }
        else
        {
            maxBytes = 65_536;
        }

        if (uid < 0 || maxBytes <= 0 || maxBytes > BrokerService.MaxRequestBytes)
        {
            throw new LauncherException("invalid UID or request bound");
        }

        BrokerService.TryGetString(environ, "BUBBLE_WITNESS_ENDPOINT", out var endpointText);
        var endpoint = endpointText.Trim();
        var (host, witnessPort) = ParseWitnessEndpoint(endpoint);

        var serverName = host;
        if (fields.TryGetValue("BUBBLE_WITNESS_SERVER_NAME", out var serverNameRaw) &&
            serverNameRaw.Kind == CanonKind.String)
        {
            var trimmed = serverNameRaw.StringValue.Trim();
            serverName = trimmed.Length == 0 ? host : trimmed;
        }

        var callerId = "bubble-broker";
        if (fields.TryGetValue("BUBBLE_BROKER_CALLER_ID", out var callerIdRaw) &&
            callerIdRaw.Kind == CanonKind.String)
        {
            callerId = callerIdRaw.StringValue.Trim();
        }

        if (callerId.Length == 0)
        {
            throw new LauncherException("caller id must not be empty");
        }

        var metricsHostText = MetricsField(fields, "BUBBLE_BROKER_METRICS_HOST");
        var metricsPortText = MetricsField(fields, "BUBBLE_BROKER_METRICS_PORT");
        var metricsHost = metricsHostText.Trim();
        var portText = metricsPortText.Trim();
        long metricsPort = 0;
        if (metricsHost.Length > 0 || portText.Length > 0)
        {
            if (metricsHost.Length == 0 || portText.Length == 0)
            {
                throw new LauncherException("metrics host and port must be set together");
            }

            if (!AsciiDigits(portText))
            {
                throw new LauncherException("metrics port must be numeric");
            }

            if (!long.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) ||
                parsed < 1 ||
                parsed > 65_535)
            {
                throw new LauncherException("metrics port out of range");
            }

            metricsPort = parsed;
        }

        var memlock = true;
        if (fields.TryGetValue("BUBBLE_BROKER_MEMLOCK", out var memlockRaw) &&
            memlockRaw.Kind == CanonKind.String)
        {
            var value = memlockRaw.StringValue;
            memlock = value != "0" && value != "false" && value != "False";
        }

        string FieldTrimmed(string name) =>
            BrokerService.TryGetString(environ, name, out var text) ? text.Trim() : string.Empty;

        return new BrokerConfig
        {
            KeyFile = FieldTrimmed("BUBBLE_BROKER_KEY_FILE"),
            StatePath = FieldTrimmed("BUBBLE_BROKER_STATE"),
            AuditPath = FieldTrimmed("BUBBLE_BROKER_AUDIT"),
            SocketPath = FieldTrimmed("BUBBLE_BROKER_SOCKET"),
            AllowedUid = uid,
            CallersFile = FieldTrimmed("BUBBLE_BROKER_CALLERS_FILE"),
            WitnessHost = host,
            WitnessPort = witnessPort,
            WitnessServerName = serverName,
            WitnessCaFile = FieldTrimmed("BUBBLE_WITNESS_CA_FILE"),
            WitnessCertfile = FieldTrimmed("BUBBLE_WITNESS_CERTFILE"),
            WitnessKeyfile = FieldTrimmed("BUBBLE_WITNESS_KEYFILE"),
            WitnessAnchorFile = FieldTrimmed("BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE"),
            CallerId = callerId,
            MaxRequestBytes = maxBytes,
            Memlock = memlock,
            MetricsHost = metricsHost,
            MetricsPort = metricsPort,
        };
    }

    /// <summary>Reads and validates the pinned witness anchor public key.</summary>
    public static HybridPublicKey LoadAnchorPublic(string filePath)
    {
        RequireRegularNotSymlink(filePath, "anchor public file is missing or unsafe");
        var text = ReadUtf8File(filePath);
        if (text is null)
        {
            throw new LauncherException("anchor public file is invalid");
        }

        CanonValue raw;
        try
        {
            raw = BrokerService.ParseJsonValue(text);
        }
        catch (Exception)
        {
            throw new LauncherException("anchor public file is invalid");
        }

        if (raw.Kind != CanonKind.Object)
        {
            throw new LauncherException("anchor public file has unexpected fields");
        }

        var fields = raw.ObjectValue;
        if (fields.Count != 3 ||
            !fields.ContainsKey("schema") ||
            !fields.ContainsKey("classical_public_hex") ||
            !fields.ContainsKey("pqc_public_hex"))
        {
            throw new LauncherException("anchor public file has unexpected fields");
        }

        if (!BrokerService.TryGetString(raw, "schema", out var schema) ||
            !string.Equals(schema, AnchorSchema, StringComparison.Ordinal))
        {
            throw new LauncherException("anchor public file schema is not supported");
        }

        if (!BrokerService.TryGetString(raw, "classical_public_hex", out var classicalHex) ||
            !BrokerService.TryGetString(raw, "pqc_public_hex", out var pqcHex))
        {
            throw new LauncherException("anchor public file is invalid");
        }

        byte[] classical;
        byte[] pqc;
        try
        {
            classical = Bytes.HexToBytes(classicalHex);
            pqc = Bytes.HexToBytes(pqcHex);
        }
        catch (Exception)
        {
            throw new LauncherException("anchor public file is invalid");
        }

        try
        {
            return new HybridPublicKey(classical, pqc);
        }
        catch (Exception)
        {
            throw new LauncherException("anchor public file is invalid");
        }
    }

    /// <summary>Reads and validates the callers policy file.</summary>
    public static Dictionary<string, CallerPolicy> LoadCallers(string filePath)
    {
        RequireRegularNotSymlink(filePath, "callers file is missing or unsafe");
        var text = ReadUtf8File(filePath);
        if (text is null)
        {
            throw new LauncherException("callers file is unreadable or malformed");
        }

        CanonValue raw;
        try
        {
            raw = BrokerService.ParseJsonValue(text);
        }
        catch (Exception)
        {
            throw new LauncherException("callers file is unreadable or malformed");
        }

        if (raw.Kind != CanonKind.Object)
        {
            throw new LauncherException("callers file has unexpected fields");
        }

        var fields = raw.ObjectValue;
        if (fields.Count != 2 || !fields.ContainsKey("schema") || !fields.ContainsKey("callers"))
        {
            throw new LauncherException("callers file has unexpected fields");
        }

        if (!BrokerService.TryGetString(raw, "schema", out var schema) ||
            !string.Equals(schema, CallersSchema, StringComparison.Ordinal))
        {
            throw new LauncherException("callers file schema is not supported");
        }

        if (!fields.TryGetValue("callers", out var callersRaw) || callersRaw.Kind != CanonKind.Array)
        {
            throw new LauncherException("callers must be a non-empty list");
        }

        if (callersRaw.ArrayValue.Count == 0)
        {
            throw new LauncherException("callers must be a non-empty list");
        }

        var result = new Dictionary<string, CallerPolicy>(StringComparer.Ordinal);
        foreach (var item in callersRaw.ArrayValue)
        {
            if (item.Kind != CanonKind.Object || !BrokerService.HasExactKeys(item, CallerEntryKeys))
            {
                throw new LauncherException("caller entry has unexpected fields");
            }

            if (!TryStrictStringList(item, "operations", out var operations) ||
                !TryStrictStringList(item, "algorithms", out var algorithms) ||
                !TryStrictStringList(item, "key_ids", out var keyIds))
            {
                throw new LauncherException("caller entry has unexpected fields");
            }

            if (!BrokerService.TryGetString(item, "caller_id", out var callerId) ||
                !BrokerService.TryGetString(item, "classical_public_hex", out var classicalHex) ||
                !BrokerService.TryGetString(item, "pqc_public_hex", out var pqcHex))
            {
                throw new LauncherException("caller entry is invalid");
            }

            CallerPolicy policy;
            try
            {
                var classical = Bytes.HexToBytes(classicalHex);
                var pqc = Bytes.HexToBytes(pqcHex);
                var publicKey = new HybridPublicKey(classical, pqc);
                policy = new CallerPolicy(callerId, publicKey, operations, algorithms, keyIds);
            }
            catch (Exception)
            {
                throw new LauncherException("caller entry is invalid");
            }

            if (result.ContainsKey(policy.CallerId))
            {
                throw new LauncherException("duplicate caller_id");
            }

            result[policy.CallerId] = policy;
        }

        return result;
    }

    /// <summary>Constructs a broker Unix socket server from config and a runtime seam.</summary>
    public static BrokerUnixServer BuildBrokerServer(
        BrokerConfig config,
        ProductionMetrics? metrics,
        IBrokerAuditRuntime? runtime)
    {
        ArgumentNullException.ThrowIfNull(config);
        var resolvedMetrics = metrics ?? new ProductionMetrics();

        HybridKeyPair keypair;
        try
        {
            keypair = KeyStore.LoadHybridKeypair(config.KeyFile);
        }
        catch (KeyStoreException error)
        {
            throw BrokerStartupException.Other(error.Message);
        }

        Dictionary<string, CallerPolicy> callers;
        try
        {
            callers = LoadCallers(config.CallersFile);
        }
        catch (LauncherException error)
        {
            throw BrokerStartupException.Launcher(error);
        }

        HybridPublicKey anchorPublic;
        try
        {
            anchorPublic = LoadAnchorPublic(config.WitnessAnchorFile);
        }
        catch (LauncherException error)
        {
            throw BrokerStartupException.Launcher(error);
        }

        if (runtime is null)
        {
            throw BrokerStartupException.Other("broker launcher runtime is unavailable");
        }

        IBrokerAuditSink audit;
        try
        {
            audit = runtime.BuildAudit(config, keypair, anchorPublic, resolvedMetrics);
        }
        catch (BrokerStartupException)
        {
            throw;
        }
        catch (Exception error)
        {
            throw BrokerStartupException.Other(error.Message);
        }

        BrokerEngine engine;
        try
        {
            engine = new BrokerEngine(keypair, callers.Values, new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = config.StatePath,
                Metrics = resolvedMetrics,
            });
        }
        catch (BrokerException error)
        {
            throw BrokerStartupException.Other(error.Message);
        }

        var options = new BrokerUnixServerOptions
        {
            AllowedUids = new HashSet<long> { config.AllowedUid },
            MaxRequestBytes = config.MaxRequestBytes,
        };
        BrokerUnixServer server;
        try
        {
            server = new BrokerUnixServer(engine, config.SocketPath, options);
        }
        catch (BrokerException error)
        {
            if (error.IsPolicy)
            {
                throw BrokerStartupException.Launcher(new LauncherException(error.Message));
            }

            throw BrokerStartupException.Other(error.Message);
        }

        server.SetMetrics(resolvedMetrics);
        return server;
    }

    /// <summary>
    /// Fail-closed memory locking: Windows treats memory locking as a no-op
    /// (matching the reference platform guard); every other platform refuses
    /// to start rather than silently running without locked memory.
    /// </summary>
    public static void LockMemory()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        throw new LauncherException("memory locking failed; refusing to start");
    }

    /// <summary>Returns the process environment as a canonical JSON object.</summary>
    public static CanonValue OsEnvironmentValue()
    {
        var pairs = new List<KeyValuePair<string, CanonValue>>();
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            var key = entry.Key?.ToString() ?? string.Empty;
            var value = entry.Value?.ToString() ?? string.Empty;
            pairs.Add(new KeyValuePair<string, CanonValue>(key, CanonValue.String(value)));
        }

        return CanonValue.Object(pairs);
    }

    /// <summary>
    /// Renders the broker launcher exit code and JSON message line without
    /// printing, used by tests and the CLI wrapper.
    /// </summary>
    public static (int ExitCode, string Output) BrokerMainReport(
        CanonValue? environ,
        IBrokerAuditRuntime? runtime)
    {
        var environment = environ ?? OsEnvironmentValue();
        BrokerConfig config;
        try
        {
            config = ParseBrokerConfigValue(environment);
        }
        catch (LauncherException error)
        {
            return (2, ErrorLine(error.Message));
        }

        if (config.Memlock)
        {
            try
            {
                LockMemory();
            }
            catch (LauncherException error)
            {
                return (2, ErrorLine(error.Message));
            }
        }

        if (runtime is null)
        {
            return (3, ErrorLine("broker startup failed"));
        }

        BrokerUnixServer server;
        try
        {
            server = BuildBrokerServer(config, null, runtime);
        }
        catch (BrokerStartupException error)
        {
            return error.IsLauncher
                ? (2, ErrorLine(error.Message))
                : (3, ErrorLine("broker startup failed"));
        }

        MetricsHTTPServer? metricsServer = null;
        if (!string.IsNullOrEmpty(config.MetricsHost))
        {
            try
            {
                var serverMetrics = server.Metrics ?? new ProductionMetrics();
                metricsServer = new MetricsHTTPServer(
                    serverMetrics,
                    config.MetricsHost,
                    (int)config.MetricsPort,
                    new MetricsHTTPServerOptions());
                metricsServer.Start();
            }
            catch (MetricsHttpException)
            {
                return (3, ErrorLine("broker startup failed"));
            }
        }

        try
        {
            server.Start();
        }
        catch (BrokerException)
        {
            try
            {
                server.Stop();
            }
            catch (Exception)
            {
                // Best-effort stop after a failed start.
            }

            if (metricsServer is not null)
            {
                try
                {
                    metricsServer.Stop();
                }
                catch (Exception)
                {
                    // Best-effort metrics stop.
                }
            }

            return (3, ErrorLine("broker startup failed"));
        }

        runtime.WaitForShutdown();
        var outcomeOk = true;
        try
        {
            server.Stop();
        }
        catch (Exception)
        {
            outcomeOk = false;
        }

        if (metricsServer is not null)
        {
            try
            {
                metricsServer.Stop();
            }
            catch (Exception)
            {
                // Best-effort metrics stop.
            }
        }

        return outcomeOk ? (0, string.Empty) : (3, ErrorLine("broker startup failed"));
    }

    /// <summary>Runs the broker launcher and returns the process exit code.</summary>
    public static int BrokerMain(CanonValue? environ, IBrokerAuditRuntime? runtime)
    {
        var (code, output) = BrokerMainReport(environ, runtime);
        if (!string.IsNullOrEmpty(output))
        {
            Console.WriteLine(output);
        }

        return code;
    }

    /// <summary>Runs the broker launcher using the process environment.</summary>
    public static int RunBrokerCli(IBrokerAuditRuntime? runtime) => BrokerMain(null, runtime);

    private static string ErrorLine(string message) =>
        Canon.Dumps(CanonValue.Object(
            ("error", CanonValue.String(message)),
            ("ok", CanonValue.Bool(false))));

    private static string MetricsField(IReadOnlyDictionary<string, CanonValue> fields, string key)
    {
        if (!fields.TryGetValue(key, out var value) || value.Kind == CanonKind.Null)
        {
            return string.Empty;
        }

        if (value.Kind != CanonKind.String)
        {
            throw new LauncherException("metrics host and port must be set together");
        }

        return value.StringValue;
    }

    private static bool TryStrictStringList(CanonValue item, string key, out List<string> values)
    {
        values = new List<string>();
        if (!item.ObjectValue.TryGetValue(key, out var raw) || raw.Kind != CanonKind.Array)
        {
            return false;
        }

        foreach (var entry in raw.ArrayValue)
        {
            if (entry.Kind != CanonKind.String)
            {
                return false;
            }

            values.Add(entry.StringValue);
        }

        return true;
    }

    private static void RequireRegularNotSymlink(string path, string missingMessage)
    {
        try
        {
            if (path is null || !File.Exists(path))
            {
                throw new LauncherException(missingMessage);
            }

            var info = new FileInfo(path);
            if (info.LinkTarget is not null)
            {
                throw new LauncherException(missingMessage);
            }

            var attributes = info.Attributes;
            if ((attributes & FileAttributes.Directory) != 0 ||
                (attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new LauncherException(missingMessage);
            }
        }
        catch (LauncherException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new LauncherException(missingMessage);
        }
    }

    private static string? ReadUtf8File(string path)
    {
        try
        {
            var data = File.ReadAllBytes(path);
            return new UTF8Encoding(false, true).GetString(data);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static bool ParsePyIntValue(CanonValue? value, out long parsed)
    {
        parsed = 0;
        if (value is null || value.Kind != CanonKind.String)
        {
            return false;
        }

        var trimmed = value.StringValue.Trim();
        if (trimmed.Length == 0)
        {
            return false;
        }

        var start = trimmed[0] == '+' || trimmed[0] == '-' ? 1 : 0;
        if (start >= trimmed.Length)
        {
            return false;
        }

        for (var index = start; index < trimmed.Length; index++)
        {
            if (trimmed[index] < '0' || trimmed[index] > '9')
            {
                return false;
            }
        }

        if (!long.TryParse(trimmed, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var result))
        {
            return false;
        }

        if (result < -9_007_199_254_740_991 || result > 9_007_199_254_740_991)
        {
            return false;
        }

        parsed = result;
        return true;
    }

    private static bool AsciiDigits(string text)
    {
        if (text.Length == 0)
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

        return true;
    }

    private static bool HasWhitespace(string text)
    {
        foreach (var c in text)
        {
            if (char.IsWhiteSpace(c))
            {
                return true;
            }
        }

        return false;
    }

    private static byte[]? ParseIpv4(string text)
    {
        var parts = text.Split('.');
        if (parts.Length != 4)
        {
            return null;
        }

        var output = new byte[4];
        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
            if (part.Length == 0 || part.Length > 3)
            {
                return null;
            }

            if (part.Length > 1 && part[0] == '0')
            {
                return null;
            }

            foreach (var c in part)
            {
                if (c < '0' || c > '9')
                {
                    return null;
                }
            }

            if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value > 255)
            {
                return null;
            }

            output[index] = (byte)value;
        }

        return output;
    }

    private static List<ushort>? ParseIpv6Side(string side, bool allowIpv4Tail)
    {
        if (side.Length == 0)
        {
            return new List<ushort>();
        }

        var groups = side.Split(':');
        var output = new List<ushort>();
        for (var index = 0; index < groups.Length; index++)
        {
            var group = groups[index];
            if (group.Contains('.'))
            {
                if (!allowIpv4Tail || index + 1 != groups.Length)
                {
                    return null;
                }

                var v4 = ParseIpv4(group);
                if (v4 is null)
                {
                    return null;
                }

                output.Add((ushort)((v4[0] << 8) | v4[1]));
                output.Add((ushort)((v4[2] << 8) | v4[3]));
                continue;
            }

            if (group.Length == 0 || group.Length > 4)
            {
                return null;
            }

            var value = 0;
            foreach (var c in group)
            {
                int digit;
                if (c >= '0' && c <= '9')
                {
                    digit = c - '0';
                }
                else if (c >= 'a' && c <= 'f')
                {
                    digit = c - 'a' + 10;
                }
                else if (c >= 'A' && c <= 'F')
                {
                    digit = c - 'A' + 10;
                }
                else
                {
                    return null;
                }

                value = value * 16 + digit;
            }

            output.Add((ushort)value);
        }

        return output;
    }

    private static byte[]? ParseIpv6(string text)
    {
        var doubleColon = text.IndexOf("::", StringComparison.Ordinal);
        if (doubleColon >= 0 &&
            text.IndexOf("::", doubleColon + 2, StringComparison.Ordinal) >= 0)
        {
            return null;
        }

        List<ushort> groups;
        if (doubleColon < 0)
        {
            var all = ParseIpv6Side(text, allowIpv4Tail: true);
            if (all is null || all.Count != 8)
            {
                return null;
            }

            groups = all;
        }
        else
        {
            var left = ParseIpv6Side(text[..doubleColon], allowIpv4Tail: false);
            var right = ParseIpv6Side(text[(doubleColon + 2)..], allowIpv4Tail: true);
            if (left is null || right is null || left.Count + right.Count >= 8)
            {
                return null;
            }

            var combined = new List<ushort>(left);
            while (combined.Count < 8 - right.Count)
            {
                combined.Add(0);
            }

            combined.AddRange(right);
            if (combined.Count != 8)
            {
                return null;
            }

            groups = combined;
        }

        var output = new byte[16];
        for (var index = 0; index < groups.Count; index++)
        {
            output[index * 2] = (byte)(groups[index] >> 8);
            output[index * 2 + 1] = (byte)(groups[index] & 0xff);
        }

        return output;
    }

    private static string Ipv6ToString(byte[] bytes)
    {
        var allZeroPrefix = true;
        for (var index = 0; index < 10; index++)
        {
            if (bytes[index] != 0)
            {
                allZeroPrefix = false;
                break;
            }
        }

        if (allZeroPrefix && bytes[10] == 0xff && bytes[11] == 0xff)
        {
            return $"::ffff:{bytes[12]}.{bytes[13]}.{bytes[14]}.{bytes[15]}";
        }

        var groups = new ushort[8];
        for (var index = 0; index < 8; index++)
        {
            groups[index] = (ushort)((bytes[index * 2] << 8) | bytes[index * 2 + 1]);
        }

        var bestStart = -1;
        var bestLength = 0;
        var start = -1;
        for (var index = 0; index <= groups.Length; index++)
        {
            if (index < groups.Length && groups[index] == 0)
            {
                if (start < 0)
                {
                    start = index;
                }
            }
            else if (start >= 0)
            {
                var length = index - start;
                if (length > bestLength)
                {
                    bestStart = start;
                    bestLength = length;
                }

                start = -1;
            }
        }

        var hexGroups = new string[groups.Length];
        for (var index = 0; index < groups.Length; index++)
        {
            hexGroups[index] = groups[index].ToString("x", CultureInfo.InvariantCulture);
        }

        if (bestLength < 2)
        {
            return string.Join(":", hexGroups);
        }

        if (bestStart < 0)
        {
            bestStart = 0;
        }

        var head = string.Join(":", hexGroups.Take(bestStart));
        var tail = string.Join(":", hexGroups.Skip(bestStart + bestLength));
        return $"{head}::{tail}";
    }

    private static (string Host, long Port) ParseWitnessEndpoint(string endpoint)
    {
        if (endpoint.Length == 0 || HasWhitespace(endpoint))
        {
            throw new LauncherException("witness endpoint must not contain whitespace");
        }

        string rawHost;
        string portText;
        var bracketed = endpoint.StartsWith('[');
        if (bracketed)
        {
            var close = endpoint[1..].IndexOf(']');
            if (close < 0)
            {
                throw new LauncherException("witness endpoint must be host:port");
            }

            var closeIndex = close + 1;
            var hostPart = endpoint[1..closeIndex];
            var rest = endpoint[(closeIndex + 1)..];
            if (!rest.StartsWith(':'))
            {
                throw new LauncherException("witness endpoint must be host:port");
            }

            if (hostPart.Length == 0 || !hostPart.Contains(':'))
            {
                throw new LauncherException("bracketed endpoint must be an IPv6 address");
            }

            rawHost = hostPart;
            portText = rest[1..];
        }
        else
        {
            var colon = endpoint.LastIndexOf(':');
            if (colon <= 0)
            {
                throw new LauncherException("witness endpoint must be host:port");
            }

            rawHost = endpoint[..colon];
            portText = endpoint[(colon + 1)..];
            if (rawHost.Contains(':') || rawHost.Contains('[') || rawHost.Contains(']'))
            {
                throw new LauncherException("witness endpoint must be host:port");
            }
        }

        if (!AsciiDigits(portText))
        {
            throw new LauncherException("witness endpoint must be host:port");
        }

        if (!long.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port < 1 ||
            port > 65_535)
        {
            throw new LauncherException("witness port out of range");
        }

        if (rawHost == "*" || rawHost == "0.0.0.0" || rawHost == "::")
        {
            throw new LauncherException("wildcard witness endpoints are not allowed");
        }

        string host;
        if (bracketed)
        {
            var parsed = ParseIpv6(rawHost);
            if (parsed is null)
            {
                throw new LauncherException("bracketed endpoint must be an IPv6 address");
            }

            var unspecified = true;
            foreach (var value in parsed)
            {
                if (value != 0)
                {
                    unspecified = false;
                    break;
                }
            }

            var mappedUnspecified = true;
            for (var index = 0; index < 10; index++)
            {
                if (parsed[index] != 0)
                {
                    mappedUnspecified = false;
                    break;
                }
            }

            if (mappedUnspecified && (parsed[10] != 0xff || parsed[11] != 0xff))
            {
                mappedUnspecified = false;
            }

            if (mappedUnspecified)
            {
                for (var index = 12; index < 16; index++)
                {
                    if (parsed[index] != 0)
                    {
                        mappedUnspecified = false;
                        break;
                    }
                }
            }

            if (unspecified || mappedUnspecified)
            {
                throw new LauncherException("wildcard witness endpoints are not allowed");
            }

            host = Ipv6ToString(parsed);
        }
        else
        {
            var v4 = ParseIpv4(rawHost);
            if (v4 is not null)
            {
                if (v4[0] == 0 && v4[1] == 0 && v4[2] == 0 && v4[3] == 0)
                {
                    throw new LauncherException("wildcard witness endpoints are not allowed");
                }

                host = $"{v4[0]}.{v4[1]}.{v4[2]}.{v4[3]}";
            }
            else
            {
                host = rawHost;
            }
        }

        if (HasWhitespace(host))
        {
            throw new LauncherException("witness host must not contain whitespace");
        }

        return (host, port);
    }
}
