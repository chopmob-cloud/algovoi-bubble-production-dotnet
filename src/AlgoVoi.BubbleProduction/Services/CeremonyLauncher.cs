using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Ceremony launcher configuration or I/O refusal (exit code 2).</summary>
public sealed class CeremonyLauncherException : Exception
{
    /// <summary>Constructs a launcher refusal.</summary>
    public CeremonyLauncherException(string message) : base(message)
    {
    }
}

/// <summary>Captured outcome of a launcher CLI invocation.</summary>
public sealed class CeremonyMainReport
{
    /// <summary>Process exit code.</summary>
    public int ExitCode { get; init; }

    /// <summary>Standard output written by the CLI.</summary>
    public string StdOut { get; init; } = string.Empty;

    /// <summary>Standard error written by the CLI.</summary>
    public string StdErr { get; init; } = string.Empty;
}

/// <summary>Options for <see cref="CeremonyLauncher.Build"/>.</summary>
public sealed class CeremonyBuildOptions
{
    /// <summary>Optional metrics registry; defaults to a fresh registry.</summary>
    public ProductionMetrics? Metrics { get; set; }
}

/// <summary>The coordinator and metrics built by <see cref="CeremonyLauncher.Build"/>.</summary>
public sealed class CeremonyBuildResult
{
    /// <summary>Validated coordinator.</summary>
    public required CeremonyCoordinator Coordinator { get; init; }

    /// <summary>Metrics registry shared with the coordinator.</summary>
    public required ProductionMetrics Metrics { get; init; }
}

/// <summary>Parameters for <see cref="CeremonyLauncher.RunCeremony"/>.</summary>
public sealed class CeremonyRunParams
{
    /// <summary>Ceremony policy JSON file.</summary>
    public string PolicyPath { get; set; } = string.Empty;

    /// <summary>Ceremony state file.</summary>
    public string StatePath { get; set; } = string.Empty;

    /// <summary>Request JSON file.</summary>
    public string RequestPath { get; set; } = string.Empty;

    /// <summary>Approvals JSON file.</summary>
    public string ApprovalsPath { get; set; } = string.Empty;

    /// <summary>Operation JSON file.</summary>
    public string OperationPath { get; set; } = string.Empty;

    /// <summary>Optional metrics snapshot destination.</summary>
    public string MetricsSnapshot { get; set; } = string.Empty;

    /// <summary>Optional exclusive result file destination.</summary>
    public string ResultFile { get; set; } = string.Empty;
}

/// <summary>
/// One-shot operator entrypoint for the ceremony coordinator. Loads a ceremony
/// policy JSON file, runs a single ceremony request with signed domain
/// approvals, optionally writes the result to an exclusive result file and a
/// Prometheus metrics snapshot, and returns reference exit codes without
/// echoing secret result values.
/// </summary>
public static class CeremonyLauncher
{
    /// <summary>Maximum accepted input JSON size.</summary>
    public const int MaxInputBytes = 1_048_576;

    /// <summary>
    /// Additive test seam: forwarded to
    /// <see cref="CeremonyCoordinatorOptions.WorkerTransport"/> when
    /// <see cref="Build"/> constructs the coordinator. Null in normal
    /// operation, where the coordinator spawns its worker subprocess.
    /// </summary>
    public static Func<string, (int ExitCode, string StdOut)>? DefaultWorkerTransport { get; set; }

    private const string CanonNonObjectMessage = "top level JSON value must be an object";

    private static readonly string[] PolicyKeys =
    [
        "k",
        "n",
        "domain_keys",
        "allowed_actions",
        "max_clock_skew",
        "max_era",
    ];

    private static readonly string[] RequiredPolicyKeys =
    [
        "k",
        "n",
        "domain_keys",
        "allowed_actions",
    ];

    private static readonly (string Flag, string Key)[] Flags =
    [
        ("--policy", "policy_path"),
        ("--state", "state_path"),
        ("--request", "request_path"),
        ("--approvals", "approvals_path"),
        ("--operation", "operation_path"),
        ("--metrics-snapshot", "metrics_snapshot"),
        ("--result-file", "result_file"),
    ];

    private static readonly string[] RequiredFlags =
    [
        "--policy",
        "--state",
        "--request",
        "--approvals",
        "--operation",
    ];

    /// <summary>Loads and validates a ceremony policy JSON file.</summary>
    public static CeremonyPolicy LoadPolicy(string policyPath)
    {
        var raw = LoadJsonObject(policyPath, "policy");
        var fields = raw.ObjectValue;
        foreach (var key in fields.Keys)
        {
            if (!PolicyKeys.Contains(key, StringComparer.Ordinal))
            {
                throw new CeremonyLauncherException("policy contains unknown fields");
            }
        }

        foreach (var required in RequiredPolicyKeys)
        {
            if (!fields.ContainsKey(required))
            {
                throw new CeremonyLauncherException("policy is missing required fields");
            }
        }

        if (fields["domain_keys"].Kind != CanonKind.Object)
        {
            throw new CeremonyLauncherException("policy domain_keys must be an object");
        }

        var domainKeys = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal);
        foreach (var pair in fields["domain_keys"].ObjectValue)
        {
            try
            {
                domainKeys[pair.Key] = HybridPublicKey.FromDict(pair.Value);
            }
            catch (Exception)
            {
                throw new CeremonyLauncherException("policy domain key is invalid");
            }
        }

        if (fields["allowed_actions"].Kind != CanonKind.Array)
        {
            throw new CeremonyLauncherException("policy allowed_actions must be a list of strings");
        }

        var actions = new List<string>();
        foreach (var rawAction in fields["allowed_actions"].ArrayValue)
        {
            if (rawAction.Kind != CanonKind.String)
            {
                throw new CeremonyLauncherException("policy allowed_actions must be a list of strings");
            }

            actions.Add(rawAction.StringValue);
        }

        var k = ProductionValues.TryIntFromValue(fields.GetValueOrDefault("k"), out var kValue) ? kValue : 0;
        var n = ProductionValues.TryIntFromValue(fields.GetValueOrDefault("n"), out var nValue) ? nValue : 0;
        long? maxClockSkew = null;
        if (fields.TryGetValue("max_clock_skew", out var skewRaw))
        {
            maxClockSkew = ProductionValues.TryIntFromValue(skewRaw, out var skewValue) ? skewValue : 0;
        }

        long? maxEra = null;
        if (fields.TryGetValue("max_era", out var eraRaw))
        {
            maxEra = ProductionValues.TryIntFromValue(eraRaw, out var eraValue) ? eraValue : 0;
        }

        try
        {
            return new CeremonyPolicy(k, n, domainKeys, actions, maxClockSkew, maxEra);
        }
        catch (CeremonyException ex)
        {
            throw new CeremonyLauncherException(ex.Message);
        }
    }

    /// <summary>Loads the policy and constructs a coordinator with metrics.</summary>
    public static CeremonyBuildResult Build(
        string policyPath,
        string statePath,
        CeremonyBuildOptions? options = null)
    {
        var metrics = options?.Metrics ?? new ProductionMetrics();
        var policy = LoadPolicy(policyPath);
        var coordinator = new CeremonyCoordinator(
            policy,
            statePath,
            new CeremonyCoordinatorOptions
            {
                Metrics = metrics,
                WorkerTransport = DefaultWorkerTransport,
            });
        return new CeremonyBuildResult
        {
            Coordinator = coordinator,
            Metrics = metrics,
        };
    }

    /// <summary>
    /// Loads inputs, executes one ceremony and optionally writes the exclusive
    /// result file and metrics snapshot.
    /// </summary>
    public static CanonValue RunCeremony(CeremonyRunParams? parameters)
    {
        if (parameters is null)
        {
            throw new CeremonyLauncherException("ceremony policy is unreadable");
        }

        var built = Build(parameters.PolicyPath, parameters.StatePath);
        var coordinator = built.Coordinator;
        var metrics = built.Metrics;
        var request = LoadJsonObject(parameters.RequestPath, "request");
        var approvalsRaw = LoadJsonObject(parameters.ApprovalsPath, "approvals");
        if (!approvalsRaw.ObjectValue.TryGetValue("approvals", out var approvals) ||
            approvals.Kind != CanonKind.Array)
        {
            throw new CeremonyLauncherException("approvals file must contain an approvals list");
        }

        var operation = LoadJsonObject(parameters.OperationPath, "operation");
        var resultTarget = parameters.ResultFile;
        var metricsSnapshot = parameters.MetricsSnapshot;
        if (!string.IsNullOrEmpty(resultTarget) &&
            !string.IsNullOrEmpty(metricsSnapshot) &&
            string.Equals(
                ResolvedDestination(resultTarget),
                ResolvedDestination(metricsSnapshot),
                StringComparison.Ordinal))
        {
            throw new CeremonyLauncherException("result and snapshot destinations must differ");
        }

        FileStream? resultStream = null;
        if (!string.IsNullOrEmpty(resultTarget))
        {
            resultStream = OpenResultExclusive(resultTarget);
        }

        var resultWritten = false;
        PreparedSnapshot? prepared = null;
        try
        {
            prepared = PrepareSnapshot(metricsSnapshot);
            var options = CanonValue.Object(("operation", operation));
            var result = coordinator.Execute(request, approvals, options);
            if (resultStream is not null)
            {
                string payload;
                try
                {
                    var record = CanonValue.Object(
                        ("ok", CanonValue.Bool(true)),
                        ("result", result));
                    payload = Canon.Dumps(record) + "\n";
                }
                catch (Exception)
                {
                    throw new CeremonyLauncherException("result file is not writable");
                }

                try
                {
                    WriteAll.Sync(resultStream, Bytes.Utf8(payload));
                    resultStream.Flush(flushToDisk: true);
                    resultStream.Dispose();
                    resultStream = null;
                }
                catch (Exception)
                {
                    throw new CeremonyLauncherException("result file is not writable");
                }

                resultWritten = true;
            }

            if (prepared is not null)
            {
                WriteSnapshot(prepared, metrics);
                prepared = null;
            }

            return result;
        }
        catch (Exception)
        {
            var hadFile = resultStream is not null;
            if (resultStream is not null)
            {
                try
                {
                    resultStream.Dispose();
                }
                catch (Exception)
                {
                    // Best effort cleanup.
                }

                resultStream = null;
            }

            if (!string.IsNullOrEmpty(resultTarget) && (hadFile || !resultWritten))
            {
                TryDelete(resultTarget);
            }

            prepared?.Discard();
            throw;
        }
    }

    /// <summary>Runs the launcher CLI contract without touching the process streams.</summary>
    public static CeremonyMainReport MainReport(IReadOnlyList<string>? argv)
    {
        var args = ParseArgs(argv ?? []);
        if (args.Error is not null)
        {
            return new CeremonyMainReport
            {
                ExitCode = 2,
                StdOut = string.Empty,
                StdErr = args.Error + "\n",
            };
        }

        var parsed = args.Values!;
        var parameters = new CeremonyRunParams
        {
            PolicyPath = parsed.GetValueOrDefault("policy_path") ?? string.Empty,
            StatePath = parsed.GetValueOrDefault("state_path") ?? string.Empty,
            RequestPath = parsed.GetValueOrDefault("request_path") ?? string.Empty,
            ApprovalsPath = parsed.GetValueOrDefault("approvals_path") ?? string.Empty,
            OperationPath = parsed.GetValueOrDefault("operation_path") ?? string.Empty,
            MetricsSnapshot = parsed.GetValueOrDefault("metrics_snapshot") ?? string.Empty,
            ResultFile = parsed.GetValueOrDefault("result_file") ?? string.Empty,
        };

        try
        {
            var result = RunCeremony(parameters);
            CanonValue record;
            if (!string.IsNullOrEmpty(parameters.ResultFile))
            {
                record = CanonValue.Object(
                    ("ok", CanonValue.Bool(true)),
                    ("result_written", CanonValue.Bool(true)));
            }
            else
            {
                record = CanonValue.Object(
                    ("ok", CanonValue.Bool(true)),
                    ("result_keys", CanonValue.Array(result.ObjectValue.Keys
                        .OrderBy(key => key, StringComparer.Ordinal)
                        .Select(key => CanonValue.String(key)))));
            }

            return new CeremonyMainReport
            {
                ExitCode = 0,
                StdOut = Canon.Dumps(record) + "\n",
                StdErr = string.Empty,
            };
        }
        catch (CeremonyException ex)
        {
            return FailureReport(1, ex.Message);
        }
        catch (CeremonyLauncherException ex)
        {
            return FailureReport(2, ex.Message);
        }
        catch (Exception)
        {
            return FailureReport(3, "ceremony execution failed");
        }
    }

    /// <summary>Runs the launcher CLI contract and returns the exit code.</summary>
    public static int CeremonyMain(IReadOnlyList<string>? argv)
    {
        var report = MainReport(argv);
        if (report.StdOut.Length > 0)
        {
            Console.Out.Write(report.StdOut);
            Console.Out.Flush();
        }

        if (report.StdErr.Length > 0)
        {
            Console.Error.Write(report.StdErr);
            Console.Error.Flush();
        }

        return report.ExitCode;
    }

    private static CeremonyMainReport FailureReport(int exitCode, string message) =>
        new()
        {
            ExitCode = exitCode,
            StdOut = Canon.Dumps(CanonValue.Object(
                ("ok", CanonValue.Bool(false)),
                ("error", CanonValue.String(message)))) + "\n",
            StdErr = string.Empty,
        };

    private static (SortedDictionary<string, string>? Values, string? Error) ParseArgs(IReadOnlyList<string> argv)
    {
        var parsed = new SortedDictionary<string, string>(StringComparer.Ordinal);
        var index = 0;
        while (index < argv.Count)
        {
            var token = argv[index];
            var flag = token;
            var value = string.Empty;
            var hasValue = false;
            if (token.StartsWith("--", StringComparison.Ordinal))
            {
                var equals = token.IndexOf('=');
                if (equals > 0)
                {
                    flag = token[..equals];
                    value = token[(equals + 1)..];
                    hasValue = true;
                }
            }

            string? key = null;
            foreach (var (name, mappedKey) in Flags)
            {
                if (string.Equals(name, flag, StringComparison.Ordinal))
                {
                    key = mappedKey;
                    break;
                }
            }

            if (key is null)
            {
                return (null, $"ceremony_launcher: error: unrecognized arguments: {token}");
            }

            if (!hasValue)
            {
                if (index + 1 >= argv.Count)
                {
                    return (null, $"ceremony_launcher: error: argument {flag}: expected one argument");
                }

                index++;
                value = argv[index];
            }

            parsed[key] = value;
            index++;
        }

        var missing = new List<string>();
        foreach (var requiredFlag in RequiredFlags)
        {
            var key = Flags.First(pair => string.Equals(pair.Flag, requiredFlag, StringComparison.Ordinal)).Key;
            if (!parsed.ContainsKey(key))
            {
                missing.Add(requiredFlag);
            }
        }

        if (missing.Count > 0)
        {
            return (null,
                $"ceremony_launcher: error: the following arguments are required: {string.Join(", ", missing)}");
        }

        return (parsed, null);
    }

    private static CanonValue LoadJsonObject(string filePath, string what)
    {
        if (Directory.Exists(filePath))
        {
            throw new CeremonyLauncherException($"{what} must be a regular file");
        }

        if (new FileInfo(filePath).LinkTarget is not null)
        {
            throw new CeremonyLauncherException($"{what} is unreadable");
        }

        FileStream handle;
        try
        {
            handle = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (Exception)
        {
            throw new CeremonyLauncherException($"{what} is unreadable");
        }

        byte[] data;
        using (handle)
        {
            long length;
            try
            {
                length = handle.Length;
            }
            catch (Exception)
            {
                throw new CeremonyLauncherException($"{what} is unreadable");
            }

            if (length > MaxInputBytes)
            {
                throw new CeremonyLauncherException($"{what} is too large");
            }

            using var buffer = new MemoryStream();
            var chunk = new byte[65536];
            try
            {
                while (true)
                {
                    var count = handle.Read(chunk, 0, chunk.Length);
                    if (count == 0)
                    {
                        break;
                    }

                    if (buffer.Length + count > MaxInputBytes)
                    {
                        throw new CeremonyLauncherException($"{what} is too large");
                    }

                    buffer.Write(chunk, 0, count);
                }
            }
            catch (CeremonyLauncherException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new CeremonyLauncherException($"{what} is unreadable");
            }

            data = buffer.ToArray();
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(data);
        }
        catch (DecoderFallbackException)
        {
            throw new CeremonyLauncherException($"{what} is not JSON");
        }

        try
        {
            return Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            if (ex.Message.Contains(CanonNonObjectMessage, StringComparison.Ordinal))
            {
                throw new CeremonyLauncherException($"{what} must be a JSON object");
            }

            throw new CeremonyLauncherException($"{what} is not JSON");
        }
    }

    private static string ResolvedDestination(string filePath)
    {
        var absolute = Path.GetFullPath(filePath);
        var parent = Path.GetDirectoryName(absolute) ?? string.Empty;
        var directory = parent;
        try
        {
            if (parent.Length > 0 && Directory.Exists(parent))
            {
                var resolved = new DirectoryInfo(parent).ResolveLinkTarget(returnFinalTarget: true);
                directory = resolved?.FullName ?? Path.GetFullPath(parent);
            }
        }
        catch (Exception)
        {
            directory = parent;
        }

        var baseName = Path.GetFileName(absolute);
        return baseName.Length == 0 ? absolute : Path.Combine(directory, baseName);
    }

    private static FileStream OpenResultExclusive(string resultPath)
    {
        if (Directory.Exists(resultPath))
        {
            throw new CeremonyLauncherException("result file is not writable");
        }

        if (new FileInfo(resultPath).LinkTarget is not null)
        {
            throw new CeremonyLauncherException("result file is not writable");
        }

        try
        {
            var stream = new FileStream(
                resultPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(resultPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch (Exception)
                {
                    // Best effort, matching the references.
                }
            }

            return stream;
        }
        catch (Exception)
        {
            throw new CeremonyLauncherException("result file is not writable");
        }
    }

    private static PreparedSnapshot? PrepareSnapshot(string targetPath)
    {
        if (string.IsNullOrEmpty(targetPath))
        {
            return null;
        }

        var target = Path.GetFullPath(targetPath);
        if (Directory.Exists(target))
        {
            throw new CeremonyLauncherException("metrics snapshot is not writable");
        }

        try
        {
            if (File.Exists(target) && new FileInfo(target).LinkTarget is not null)
            {
                throw new CeremonyLauncherException("metrics snapshot is not writable");
            }
        }
        catch (CeremonyLauncherException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new CeremonyLauncherException("metrics snapshot is not writable");
        }

        var directory = Path.GetDirectoryName(target);
        var baseName = Path.GetFileName(target);
        if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(baseName))
        {
            throw new CeremonyLauncherException("metrics snapshot is not writable");
        }

        for (var attempt = 0; attempt < 8; attempt++)
        {
            var random = Bytes.BytesToHex(Bytes.RandomBytes(8));
            var temp = Path.Combine(directory, $".{baseName}.{random}.tmp");
            try
            {
                var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                if (!OperatingSystem.IsWindows())
                {
                    try
                    {
                        File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    }
                    catch (Exception)
                    {
                        // Best effort, matching the references.
                    }
                }

                return new PreparedSnapshot(stream, temp, target);
            }
            catch (IOException) when (File.Exists(temp))
            {
                continue;
            }
            catch (Exception)
            {
                throw new CeremonyLauncherException("metrics snapshot is not writable");
            }
        }

        throw new CeremonyLauncherException("metrics snapshot is not writable");
    }

    private static void WriteSnapshot(PreparedSnapshot prepared, ProductionMetrics metrics)
    {
        var stream = prepared.TakeFile();
        if (stream is null)
        {
            throw new CeremonyLauncherException("metrics snapshot is not writable");
        }

        try
        {
            var data = metrics.RenderPrometheus();
            WriteAll.Sync(stream, Bytes.Utf8(data));
            stream.Flush(flushToDisk: true);
            stream.Dispose();
        }
        catch (Exception)
        {
            throw new CeremonyLauncherException("metrics snapshot is not writable");
        }

        try
        {
            File.Move(prepared.TempPath, prepared.TargetPath, overwrite: true);
            ProductionCommon.FsyncDirectory(Path.GetDirectoryName(prepared.TargetPath) ?? ".");
            prepared.Disarm();
        }
        catch (Exception)
        {
            throw new CeremonyLauncherException("metrics snapshot is not writable");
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

    private sealed class PreparedSnapshot
    {
        private FileStream? _file;
        private bool _armed;

        public PreparedSnapshot(FileStream file, string tempPath, string targetPath)
        {
            _file = file;
            TempPath = tempPath;
            TargetPath = targetPath;
            _armed = true;
        }

        public string TempPath { get; }

        public string TargetPath { get; }

        public FileStream? TakeFile()
        {
            var file = _file;
            _file = null;
            return file;
        }

        public void Disarm() => _armed = false;

        public void Discard()
        {
            if (!_armed)
            {
                return;
            }

            try
            {
                _file?.Dispose();
            }
            catch (Exception)
            {
                // Best effort cleanup.
            }

            _file = null;
            TryDelete(TempPath);
            _armed = false;
        }
    }
}
