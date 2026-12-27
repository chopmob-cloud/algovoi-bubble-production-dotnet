using System.Globalization;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Transport;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>
/// Startup failure classification: launcher configuration refusals exit with
/// code 2, all other startup failures exit with code 3.
/// </summary>
public sealed class WitnessStartupException : Exception
{
    private WitnessStartupException(bool isLauncher, string message) : base(message)
    {
        IsLauncher = isLauncher;
    }

    /// <summary>Reports whether this failure is a launcher configuration refusal.</summary>
    public bool IsLauncher { get; }

    /// <summary>Wraps a launcher refusal (exit code 2).</summary>
    public static WitnessStartupException Launcher(LauncherException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new WitnessStartupException(true, error.Message);
    }

    /// <summary>Constructs a non-launcher startup failure (exit code 3).</summary>
    public static WitnessStartupException Other(string message) => new(false, message);
}

/// <summary>The parsed witness launcher configuration.</summary>
public sealed class WitnessConfig
{
    /// <summary>Owner-only hybrid witness key seed file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Durable witness state path.</summary>
    public string StatePath { get; set; } = string.Empty;

    /// <summary>Declared witness host (distinct from <see cref="BrokerHost"/>).</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>Declared broker host.</summary>
    public string BrokerHost { get; set; } = string.Empty;

    /// <summary>TLS listener bind host.</summary>
    public string BindHost { get; set; } = string.Empty;

    /// <summary>TLS listener port (0 selects an ephemeral port).</summary>
    public long Port { get; set; }

    /// <summary>Server certificate chain PEM file.</summary>
    public string CertFile { get; set; } = string.Empty;

    /// <summary>Server private key PEM file.</summary>
    public string TlsKeyFile { get; set; } = string.Empty;

    /// <summary>Trusted client CA certificate PEM file.</summary>
    public string ClientCaFile { get; set; } = string.Empty;

    /// <summary>Caller tokens allowed to connect.</summary>
    public List<string> AllowedCallers { get; set; } = new();

    /// <summary>Per-caller stream grants, sorted by caller token.</summary>
    public List<KeyValuePair<string, List<string>>> StreamGrants { get; set; } = new();

    /// <summary>Witness anchor id; defaults to <c>witness-1</c>.</summary>
    public string KeyId { get; set; } = "witness-1";

    /// <summary>Request deadline seconds; defaults to <c>5.0</c>.</summary>
    public double RequestTimeout { get; set; } = 5.0;

    /// <summary>Maximum concurrent connections; default 16.</summary>
    public long MaxConnections { get; set; } = 16;

    /// <summary>Whether the launcher requires memory locking.</summary>
    public bool Memlock { get; set; } = true;

    /// <summary>Optional metrics HTTP host.</summary>
    public string MetricsHost { get; set; } = string.Empty;

    /// <summary>Optional metrics HTTP port.</summary>
    public long MetricsPort { get; set; }

    /// <summary>Redacted representation; never exposes paths, key material or environment.</summary>
    public override string ToString() => "WitnessConfig(<paths, key material and environment hidden>)";
}

/// <summary>Blocks until the host requests shutdown (SIGTERM/SIGINT in the entrypoint).</summary>
public interface IWitnessShutdown
{
    /// <summary>Waits until shutdown is requested.</summary>
    void WaitForShutdown();
}

/// <summary>
/// Witness launcher configuration, server wiring, shutdown seam and exit-code
/// reporting. The embedder supplies an <see cref="IWitnessShutdown"/> that
/// blocks until SIGTERM/SIGINT (or the host's shutdown trigger) and returns,
/// after which the listener and optional metrics exporter are stopped cleanly.
/// </summary>
public static class WitnessLauncher
{
    /// <summary>Mandatory witness launcher environment names.</summary>
    public static readonly string[] RequiredEnv =
    [
        "BUBBLE_WITNESS_KEY_FILE",
        "BUBBLE_WITNESS_STATE_PATH",
        "BUBBLE_WITNESS_HOST",
        "BUBBLE_WITNESS_BROKER_HOST",
        "BUBBLE_WITNESS_BIND_HOST",
        "BUBBLE_WITNESS_PORT",
        "BUBBLE_WITNESS_CERTFILE",
        "BUBBLE_WITNESS_KEYFILE",
        "BUBBLE_WITNESS_CLIENT_CA_FILE",
        "BUBBLE_WITNESS_ALLOWED_CALLERS",
        "BUBBLE_WITNESS_STREAM_GRANTS",
    ];

    private const long MaxSafeInteger = 9_007_199_254_740_991L;

    /// <summary>Validates launcher environment configuration from a JSON value.</summary>
    public static WitnessConfig ParseWitnessConfigValue(CanonValue? environ)
    {
        if (environ is null || environ.Kind != CanonKind.Object)
        {
            throw new LauncherException("environment must be a mapping");
        }

        return ParseWitnessConfig(environ);
    }

    /// <summary>Validates launcher environment configuration.</summary>
    public static WitnessConfig ParseWitnessConfig(CanonValue? environ)
    {
        if (environ is null || environ.Kind != CanonKind.Object)
        {
            throw new LauncherException("environment must be a mapping");
        }

        var fields = environ.ObjectValue;
        foreach (var name in RequiredEnv)
        {
            if (!TryEnvText(fields, name, out var value) || string.IsNullOrWhiteSpace(value))
            {
                throw new LauncherException($"missing configuration: {name}");
            }
        }

        var port = ParseIntStrict(FieldValue(fields, "BUBBLE_WITNESS_PORT"));
        double? timeout;
        if (fields.TryGetValue("BUBBLE_WITNESS_REQUEST_TIMEOUT", out var timeoutRaw))
        {
            timeout = ParseFloatLoose(timeoutRaw);
        }
        else
        {
            timeout = ParseFloatLooseText("5.0");
        }

        long? maxConnections;
        if (fields.TryGetValue("BUBBLE_WITNESS_MAX_CONNECTIONS", out var maxRaw))
        {
            maxConnections = ParseIntStrict(maxRaw);
        }
        else
        {
            maxConnections = ParseIntStrictText("16");
        }

        if (port is null || timeout is null || maxConnections is null)
        {
            throw new LauncherException("invalid numeric configuration");
        }

        if (port < 0 || port > 65_535)
        {
            throw new LauncherException("witness port out of range");
        }

        var timeoutValue = timeout.Value;
        if (double.IsNaN(timeoutValue) || double.IsInfinity(timeoutValue) || timeoutValue <= 0.0)
        {
            throw new LauncherException("request timeout must be a positive finite number");
        }

        if (timeoutValue > TlsDer.MaxTimeoutSeconds)
        {
            throw new LauncherException("request timeout out of range");
        }

        if (maxConnections < 1 || maxConnections > 128)
        {
            throw new LauncherException("max connections out of range");
        }

        var memlock = true;
        if (fields.TryGetValue("BUBBLE_WITNESS_MEMLOCK", out var memlockRaw) &&
            memlockRaw.Kind == CanonKind.String)
        {
            var value = memlockRaw.StringValue;
            memlock = value != "0" && value != "false" && value != "False";
        }

        string? metricsHostRaw;
        if (!fields.TryGetValue("BUBBLE_WITNESS_METRICS_HOST", out var metricsHostValue))
        {
            metricsHostRaw = string.Empty;
        }
        else if (metricsHostValue.Kind == CanonKind.String)
        {
            metricsHostRaw = metricsHostValue.StringValue;
        }
        else
        {
            metricsHostRaw = null;
        }

        string? metricsPortRaw;
        if (!fields.TryGetValue("BUBBLE_WITNESS_METRICS_PORT", out var metricsPortValue))
        {
            metricsPortRaw = string.Empty;
        }
        else if (metricsPortValue.Kind == CanonKind.String)
        {
            metricsPortRaw = metricsPortValue.StringValue;
        }
        else
        {
            metricsPortRaw = null;
        }

        if (metricsHostRaw is null || metricsPortRaw is null)
        {
            throw new LauncherException("metrics host and port must be set together");
        }

        var metricsHost = metricsHostRaw.Trim();
        var metricsPortText = metricsPortRaw.Trim();
        long metricsPort = 0;
        if (metricsHost.Length > 0 || metricsPortText.Length > 0)
        {
            if (metricsHost.Length == 0 || metricsPortText.Length == 0)
            {
                throw new LauncherException("metrics host and port must be set together");
            }

            if (!AsciiDigits(metricsPortText))
            {
                throw new LauncherException("metrics port must be numeric");
            }

            if (!long.TryParse(
                    metricsPortText,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out var parsed) ||
                parsed < 1 ||
                parsed > 65_535)
            {
                throw new LauncherException("metrics port out of range");
            }

            metricsPort = parsed;
        }

        var callersRaw = TryEnvText(fields, "BUBBLE_WITNESS_ALLOWED_CALLERS", out var callersText)
            ? callersText
            : string.Empty;
        var callers = callersRaw
            .Split(',')
            .Select(part => part.Trim())
            .Where(part => part.Length > 0)
            .ToList();
        if (callers.Count == 0)
        {
            throw new LauncherException("allowed callers must not be empty");
        }

        var grantsRaw = TryEnvText(fields, "BUBBLE_WITNESS_STREAM_GRANTS", out var grantsText)
            ? grantsText
            : string.Empty;
        var grants = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var part in grantsRaw.Split(','))
        {
            var pair = part.Trim();
            if (pair.Length == 0)
            {
                continue;
            }

            var colon = pair.IndexOf(':');
            if (colon < 0)
            {
                throw new LauncherException("stream grants must be caller:stream pairs");
            }

            var caller = pair[..colon].Trim();
            var stream = pair[(colon + 1)..].Trim();
            if (caller.Length == 0 || stream.Length == 0 || !callers.Contains(caller, StringComparer.Ordinal))
            {
                throw new LauncherException("stream grant names an unknown caller or stream");
            }

            if (!grants.TryGetValue(caller, out var bucket))
            {
                bucket = new List<string>();
                grants[caller] = bucket;
            }

            if (!bucket.Contains(stream, StringComparer.Ordinal))
            {
                bucket.Add(stream);
            }
        }

        if (grants.Count == 0)
        {
            throw new LauncherException("stream grants must not be empty");
        }

        string keyId;
        if (!fields.TryGetValue("BUBBLE_WITNESS_KEY_ID", out var keyIdRaw))
        {
            keyId = "witness-1";
        }
        else if (keyIdRaw.Kind == CanonKind.String)
        {
            var trimmed = keyIdRaw.StringValue.Trim();
            keyId = trimmed.Length == 0 ? "witness-1" : trimmed;
        }
        else
        {
            throw new LauncherException("invalid numeric configuration");
        }

        string FieldTrimmed(string name) =>
            TryEnvText(fields, name, out var text) ? text.Trim() : string.Empty;

        return new WitnessConfig
        {
            KeyFile = FieldTrimmed("BUBBLE_WITNESS_KEY_FILE"),
            StatePath = FieldTrimmed("BUBBLE_WITNESS_STATE_PATH"),
            Host = FieldTrimmed("BUBBLE_WITNESS_HOST"),
            BrokerHost = FieldTrimmed("BUBBLE_WITNESS_BROKER_HOST"),
            BindHost = FieldTrimmed("BUBBLE_WITNESS_BIND_HOST"),
            Port = port.Value,
            CertFile = FieldTrimmed("BUBBLE_WITNESS_CERTFILE"),
            TlsKeyFile = FieldTrimmed("BUBBLE_WITNESS_KEYFILE"),
            ClientCaFile = FieldTrimmed("BUBBLE_WITNESS_CLIENT_CA_FILE"),
            AllowedCallers = callers,
            StreamGrants = grants
                .Select(pair => new KeyValuePair<string, List<string>>(pair.Key, pair.Value))
                .ToList(),
            KeyId = keyId,
            RequestTimeout = timeoutValue,
            MaxConnections = maxConnections.Value,
            Memlock = memlock,
            MetricsHost = metricsHost,
            MetricsPort = metricsPort,
        };
    }

    /// <summary>Locks process memory when required; fails closed on POSIX and is a no-op on Windows.</summary>
    public static void LockMemory()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        throw new LauncherException("memory locking failed; refusing to start");
    }

    /// <summary>Constructs a witness TLS server from a parsed config.</summary>
    public static WitnessTlsServer BuildWitnessServer(
        WitnessConfig config,
        ProductionMetrics? metrics = null,
        TlsRevocationPolicyOptions? revocationOptions = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        var resolved = metrics ?? new ProductionMetrics();
        HybridKeyPair keypair;
        try
        {
            keypair = KeyStore.LoadHybridKeypair(config.KeyFile);
        }
        catch (KeyStoreException error)
        {
            throw WitnessStartupException.Other(error.Message);
        }

        Witness witness;
        try
        {
            witness = new Witness(
                keypair,
                config.StatePath,
                new WitnessOptions
                {
                    Host = config.Host,
                    BrokerHost = config.BrokerHost,
                    KeyId = config.KeyId,
                    Metrics = resolved,
                });
        }
        catch (WitnessException error)
        {
            throw WitnessStartupException.Other(error.Message);
        }

        var grants = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var pair in config.StreamGrants)
        {
            grants[pair.Key] = new List<string>(pair.Value);
        }

        WitnessTlsServer server;
        try
        {
            if (config.Port < int.MinValue || config.Port > int.MaxValue)
            {
                throw new WitnessServiceException("port is out of range");
            }

            server = new WitnessTlsServer(
                witness,
                config.BindHost,
                (int)config.Port,
                new WitnessTlsServerOptions
                {
                    CertFile = config.CertFile,
                    KeyFile = config.TlsKeyFile,
                    ClientCaFile = config.ClientCaFile,
                    AllowedCallers = new List<string>(config.AllowedCallers),
                    StreamGrants = grants,
                    MaxRequestBytes = null,
                    RequestTimeout = config.RequestTimeout,
                    MaxConnections = config.MaxConnections,
                    Revocation = null,
                    RevocationOptions = revocationOptions,
                });
        }
        catch (WitnessServiceException error)
        {
            throw WitnessStartupException.Other(error.Message);
        }

        server.Metrics = resolved;
        return server;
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
    /// Renders the witness launcher exit code and JSON message line without
    /// printing, used by tests and the CLI wrapper.
    /// </summary>
    public static (int ExitCode, string Output) WitnessMainReport(
        CanonValue? environ,
        IWitnessShutdown? shutdown,
        TlsRevocationPolicyOptions? revocationOptions = null)
    {
        var environment = environ ?? OsEnvironmentValue();
        WitnessConfig config;
        try
        {
            config = ParseWitnessConfigValue(environment);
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

        WitnessTlsServer server;
        try
        {
            server = BuildWitnessServer(config, null, revocationOptions);
        }
        catch (WitnessStartupException error)
        {
            return error.IsLauncher
                ? (2, ErrorLine(error.Message))
                : (3, ErrorLine("witness startup failed"));
        }

        MetricsHTTPServer? metricsServer = null;
        if (!string.IsNullOrEmpty(config.MetricsHost))
        {
            try
            {
                metricsServer = new MetricsHTTPServer(
                    server.Metrics ?? new ProductionMetrics(),
                    config.MetricsHost,
                    (int)config.MetricsPort,
                    new MetricsHTTPServerOptions());
                metricsServer.Start();
            }
            catch (Exception)
            {
                StopQuietly(server);
                if (metricsServer is not null)
                {
                    StopMetricsQuietly(metricsServer);
                }

                return (3, ErrorLine("witness startup failed"));
            }
        }

        try
        {
            server.Start();
        }
        catch (Exception)
        {
            StopQuietly(server);
            if (metricsServer is not null)
            {
                StopMetricsQuietly(metricsServer);
            }

            return (3, ErrorLine("witness startup failed"));
        }

        if (shutdown is null)
        {
            StopQuietly(server);
            if (metricsServer is not null)
            {
                StopMetricsQuietly(metricsServer);
            }

            return (3, ErrorLine("witness startup failed"));
        }

        shutdown.WaitForShutdown();
        var stopped = true;
        try
        {
            server.Stop();
        }
        catch (Exception)
        {
            stopped = false;
        }

        try
        {
            server.Dispose();
        }
        catch (Exception)
        {
        }

        if (!stopped)
        {
            if (metricsServer is not null)
            {
                StopMetricsQuietly(metricsServer);
            }

            return (3, ErrorLine("witness startup failed"));
        }

        if (metricsServer is not null)
        {
            try
            {
                metricsServer.Stop();
            }
            catch (Exception)
            {
                return (3, ErrorLine("witness startup failed"));
            }
        }

        return (0, string.Empty);
    }

    /// <summary>Runs the witness launcher and returns the process exit code.</summary>
    public static int WitnessMain(CanonValue? environ, IWitnessShutdown? shutdown)
    {
        var (code, output) = WitnessMainReport(environ, shutdown);
        if (!string.IsNullOrEmpty(output))
        {
            Console.WriteLine(output);
        }

        return code;
    }

    /// <summary>Runs the witness launcher using the process environment.</summary>
    public static int RunWitnessCli(IWitnessShutdown? shutdown) => WitnessMain(null, shutdown);

    private static void StopQuietly(WitnessTlsServer server)
    {
        try
        {
            server.Stop();
        }
        catch (Exception)
        {
        }

        try
        {
            server.Dispose();
        }
        catch (Exception)
        {
        }
    }

    private static void StopMetricsQuietly(MetricsHTTPServer metricsServer)
    {
        try
        {
            metricsServer.Stop();
        }
        catch (Exception)
        {
        }
    }

    private static string ErrorLine(string message) =>
        Canon.Dumps(CanonValue.Object(
            ("error", CanonValue.String(message)),
            ("ok", CanonValue.Bool(false))));

    private static bool TryEnvText(
        IReadOnlyDictionary<string, CanonValue> fields,
        string key,
        out string value)
    {
        if (fields.TryGetValue(key, out var raw) && raw.Kind == CanonKind.String)
        {
            value = raw.StringValue;
            return true;
        }

        value = string.Empty;
        return false;
    }

    private static CanonValue? FieldValue(IReadOnlyDictionary<string, CanonValue> fields, string key) =>
        fields.TryGetValue(key, out var raw) ? raw : null;

    private static long? ParseIntStrict(CanonValue? value)
    {
        if (value is null || value.Kind != CanonKind.String)
        {
            return null;
        }

        return ParseIntStrictText(value.StringValue);
    }

    private static long? ParseIntStrictText(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.Length == 0)
        {
            return null;
        }

        var start = trimmed[0] is '+' or '-' ? 1 : 0;
        if (start >= trimmed.Length)
        {
            return null;
        }

        for (var index = start; index < trimmed.Length; index++)
        {
            if (trimmed[index] < '0' || trimmed[index] > '9')
            {
                return null;
            }
        }

        if (!long.TryParse(
                trimmed,
                NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture,
                out var parsed))
        {
            return null;
        }

        if (parsed < -MaxSafeInteger || parsed > MaxSafeInteger)
        {
            return null;
        }

        return parsed;
    }

    private static double? ParseFloatLoose(CanonValue? value)
    {
        if (value is null || value.Kind != CanonKind.String)
        {
            return null;
        }

        return ParseFloatLooseText(value.StringValue);
    }

    private static double? ParseFloatLooseText(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.Length == 0)
        {
            return null;
        }

        var lower = AsciiLower(trimmed);
        double sign;
        string body;
        if (lower.StartsWith('+'))
        {
            sign = 1.0;
            body = lower[1..];
        }
        else if (lower.StartsWith('-'))
        {
            sign = -1.0;
            body = lower[1..];
        }
        else
        {
            sign = 1.0;
            body = lower;
        }

        if (body == "inf" || body == "infinity")
        {
            return sign * double.PositiveInfinity;
        }

        if (body == "nan")
        {
            return double.NaN;
        }

        var index = 0;
        var digitBefore = false;
        while (index < body.Length && body[index] >= '0' && body[index] <= '9')
        {
            digitBefore = true;
            index++;
        }

        var dotSeen = false;
        if (index < body.Length && body[index] == '.')
        {
            dotSeen = true;
            index++;
        }

        var digitAfter = false;
        while (index < body.Length && body[index] >= '0' && body[index] <= '9')
        {
            digitAfter = true;
            index++;
        }

        var valid = false;
        if (digitBefore || digitAfter || dotSeen)
        {
            if (index == body.Length)
            {
                valid = true;
            }
            else if (body[index] == 'e' && (digitBefore || digitAfter))
            {
                index++;
                if (index < body.Length && (body[index] == '+' || body[index] == '-'))
                {
                    index++;
                }

                var exponentDigits = false;
                while (index < body.Length && body[index] >= '0' && body[index] <= '9')
                {
                    exponentDigits = true;
                    index++;
                }

                if (exponentDigits && index == body.Length)
                {
                    valid = true;
                }
            }
        }

        if (!valid)
        {
            return null;
        }

        return double.TryParse(
            trimmed,
            NumberStyles.Float,
            CultureInfo.InvariantCulture,
            out var parsed)
            ? parsed
            : null;
    }

    private static string AsciiLower(string text)
    {
        var chars = text.ToCharArray();
        for (var index = 0; index < chars.Length; index++)
        {
            if (chars[index] >= 'A' && chars[index] <= 'Z')
            {
                chars[index] = (char)(chars[index] + 32);
            }
        }

        return new string(chars);
    }

    private static bool AsciiDigits(string text)
    {
        if (text.Length == 0)
        {
            return false;
        }

        foreach (var character in text)
        {
            if (character < '0' || character > '9')
            {
                return false;
            }
        }

        return true;
    }
}
