using System.Diagnostics;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Base refusal for the durable witness anchor.</summary>
public class WitnessException : Exception
{
    /// <summary>Constructs a base witness refusal.</summary>
    public WitnessException(string message) : base(message)
    {
    }
}

/// <summary>Witness refused a stale, out-of-order or non-genesis head.</summary>
public sealed class WitnessRollbackException : WitnessException
{
    /// <summary>Constructs a rollback or sequence-gap refusal.</summary>
    public WitnessRollbackException(string message) : base(message)
    {
    }
}

/// <summary>Witness already anchored a different digest at this sequence.</summary>
public sealed class WitnessConflictException : WitnessException
{
    /// <summary>Constructs a same-sequence conflict refusal.</summary>
    public WitnessConflictException(string message) : base(message)
    {
    }
}

/// <summary>Configures <see cref="Witness"/>.</summary>
public sealed class WitnessOptions
{
    /// <summary>Declared host running the witness (bounded token).</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>Declared host running the broker (bounded token, distinct from <see cref="Host"/>).</summary>
    public string BrokerHost { get; set; } = string.Empty;

    /// <summary>Anchor id; <c>null</c> or an empty string selects <c>witness-1</c>.</summary>
    public string? KeyId { get; set; }

    /// <summary>Optional metrics registry for conflict counters.</summary>
    public ProductionMetrics? Metrics { get; set; }

    /// <summary>Optional clock override; defaults to the system wall clock.</summary>
    public Func<DateTimeOffset>? Clock { get; set; }

    /// <summary>Optional witness state lock timeout in seconds (default 10.0).</summary>
    public double? LockTimeout { get; set; }

    /// <summary>Optional process-liveness override; defaults to the platform probe.</summary>
    public Func<long, bool>? ProcessAlive { get; set; }
}

/// <summary>
/// Durable monotonic head anchor signed by a separate witness key. The host
/// separation is enforced on declared host names; it is not remote
/// attestation. State mutations are serialised across processes with an
/// exclusive link-published lock file carrying the owner PID and a per-process
/// token, so a crashed writer's lock is reclaimed while a live writer's lock is
/// never stolen by age.
/// </summary>
public sealed class Witness : IAuditHeadOwner
{
    /// <summary>Witness state and receipt schema identifier.</summary>
    public const string WitnessSchema = "bubble-production-witness-v1";

    /// <summary>Genesis previous-digest value (64 zero characters).</summary>
    public const string GenesisDigest =
        "0000000000000000000000000000000000000000000000000000000000000000";

    private const string CanonNonObjectMessage = "top level JSON value must be an object";

    private static readonly TimeSpan LockSleep = TimeSpan.FromMilliseconds(10);
    private static readonly string ProcessToken = FormatUuid(Bytes.RandomBytes(16));
    private static readonly HashSet<string> ReceiptKeys = new(StringComparer.Ordinal)
    {
        "anchor_id",
        "digest",
        "previous_digest",
        "schema",
        "sequence",
        "statement",
        "stream_id",
    };
    private static readonly HashSet<string> ReceiptPayloadKeys = new(StringComparer.Ordinal)
    {
        "anchor_id",
        "digest",
        "previous_digest",
        "schema",
        "sequence",
        "stream_id",
    };

    private readonly HybridKeyPair _keypair;
    private readonly HybridPublicKey _public;
    private readonly string _path;
    private readonly string _keyId;
    private readonly ProductionMetrics? _metrics;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<long, bool> _processAlive;
    private readonly TimeSpan _lockTimeout;

    /// <summary>Validates options and loads witness state.</summary>
    public Witness(HybridKeyPair? keypair, string path, WitnessOptions? options)
    {
        ArgumentNullException.ThrowIfNull(path);
        options ??= new WitnessOptions();
        _metrics = options.Metrics;
        if (keypair is null)
        {
            throw new WitnessException("witness keypair must be a HybridKeyPair");
        }

        if (!IsToken(options.Host))
        {
            throw new WitnessException("witness host must be a bounded token");
        }

        if (!IsToken(options.BrokerHost))
        {
            throw new WitnessException("broker host must be a bounded token");
        }

        if (string.Equals(HostKey(options.Host), HostKey(options.BrokerHost), StringComparison.Ordinal))
        {
            throw new WitnessException("witness must be on a separate host from the broker");
        }

        var keyId = string.IsNullOrEmpty(options.KeyId) ? "witness-1" : options.KeyId!;
        if (!IsToken(keyId))
        {
            throw new WitnessException("witness key_id must be a bounded token");
        }

        _keypair = keypair;
        _public = keypair.Public;
        _path = Path.GetFullPath(path);
        _keyId = keyId;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow);
        var lockTimeout = options.LockTimeout ?? 10.0;
        if (double.IsNaN(lockTimeout) || double.IsInfinity(lockTimeout) || lockTimeout <= 0.0)
        {
            throw new WitnessException("lock_timeout must be a positive finite number");
        }

        _lockTimeout = TimeSpan.FromSeconds(lockTimeout);
        _processAlive = options.ProcessAlive ?? ProcessAlivePlatform;
        _ = Load();
    }

    /// <summary>Returns the witness verification public key.</summary>
    public HybridPublicKey Public => _public;

    /// <summary>Returns the witness anchor identifier.</summary>
    public string AnchorId => _keyId;

    /// <summary>Redacted representation; never exposes private material.</summary>
    public override string ToString() => "Witness(<private key hidden>)";

    /// <summary>Reports whether <paramref name="pid"/> refers to a live process.</summary>
    public static bool ProcessAlivePlatform(long pid)
    {
        if (pid <= 0 || pid > int.MaxValue)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById((int)pid);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (Exception)
        {
            // Fail closed on probe failure: treat a foreign pid as alive.
            return true;
        }
    }

    /// <summary>Verifies a witness receipt value against a hybrid public key (fail-closed).</summary>
    public static bool VerifyReceipt(CanonValue? receipt, HybridPublicKey? publicKey)
    {
        if (receipt is null || receipt.Kind != CanonKind.Object)
        {
            return false;
        }

        return VerifyReceiptObject(receipt, publicKey);
    }

    /// <summary>Verifies a witness receipt object against a hybrid public key (fail-closed).</summary>
    public static bool VerifyReceiptObject(CanonValue? receipt, HybridPublicKey? publicKey)
    {
        try
        {
            if (receipt is null || receipt.Kind != CanonKind.Object || publicKey is null)
            {
                return false;
            }

            var fields = receipt.ObjectValue;
            if (fields.Count != ReceiptKeys.Count || !fields.Keys.All(ReceiptKeys.Contains))
            {
                return false;
            }

            if (!string.Equals(StringField(receipt, "schema"), WitnessSchema, StringComparison.Ordinal))
            {
                return false;
            }

            var streamId = StringField(receipt, "stream_id");
            if (!IsToken(streamId))
            {
                return false;
            }

            if (!ProductionValues.TryIntFromValue(fields.GetValueOrDefault("sequence"), out var sequence) ||
                sequence < 1)
            {
                return false;
            }

            var digest = StringField(receipt, "digest");
            if (!ProductionValues.IsHex64(digest))
            {
                return false;
            }

            var previousDigest = StringField(receipt, "previous_digest");
            if (!ProductionValues.IsHex64(previousDigest))
            {
                return false;
            }

            var anchorId = StringField(receipt, "anchor_id");
            if (!IsToken(anchorId))
            {
                return false;
            }

            if (fields["statement"].Kind != CanonKind.Object)
            {
                return false;
            }

            var statement = fields["statement"];
            if (!ProductionCommon.VerifySignedStatement(statement, publicKey, expectedEra: 0))
            {
                return false;
            }

            if (!statement.ObjectValue.TryGetValue("payload", out var payload) ||
                payload.Kind != CanonKind.Object)
            {
                return false;
            }

            var payloadFields = payload.ObjectValue;
            if (payloadFields.Count != ReceiptPayloadKeys.Count ||
                !payloadFields.Keys.All(ReceiptPayloadKeys.Contains))
            {
                return false;
            }

            return string.Equals(StringField(payload, "schema"), WitnessSchema, StringComparison.Ordinal) &&
                   string.Equals(StringField(payload, "stream_id"), streamId, StringComparison.Ordinal) &&
                   ProductionValues.TryIntFromValue(
                       payloadFields.GetValueOrDefault("sequence"),
                       out var payloadSequence) &&
                   payloadSequence == sequence &&
                   string.Equals(StringField(payload, "digest"), digest, StringComparison.Ordinal) &&
                   string.Equals(
                       StringField(payload, "previous_digest"),
                       previousDigest,
                       StringComparison.Ordinal) &&
                   string.Equals(
                       StringField(payload, "anchor_id"),
                       anchorId,
                       StringComparison.Ordinal);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Returns the stored head for a stream, or <c>null</c> when absent.</summary>
    public CanonValue? Head(string streamId)
    {
        if (!IsToken(streamId))
        {
            throw new WitnessException("stream_id must be a bounded token");
        }

        return WithFileLock(() =>
        {
            var state = Load();
            if (!state.Streams.TryGetValue(streamId, out var entry))
            {
                return null;
            }

            return CanonValue.Object(
                ("sequence", CanonValue.Int(entry.Sequence)),
                ("digest", CanonValue.String(entry.Digest)),
                ("receipt", entry.Receipt));
        });
    }

    /// <summary>Records a monotonic head and returns the signed receipt.</summary>
    public CanonValue Anchor(string streamId, long sequence, string digest)
    {
        if (!IsToken(streamId))
        {
            throw new WitnessException("stream_id must be a bounded token");
        }

        if (sequence < 1)
        {
            throw new WitnessException("sequence must be an integer >= 1");
        }

        if (!ProductionValues.IsHex64(digest))
        {
            throw new WitnessException("digest must be 64 lowercase hex characters");
        }

        return WithFileLock(() =>
        {
            var state = Load();
            var previousDigest = GenesisDigest;
            if (state.Streams.TryGetValue(streamId, out var current))
            {
                if (sequence < current.Sequence)
                {
                    CountConflict("head_conflict");
                    throw new WitnessRollbackException("witness head rollback refused");
                }

                if (sequence == current.Sequence)
                {
                    if (string.Equals(digest, current.Digest, StringComparison.Ordinal))
                    {
                        return current.Receipt;
                    }

                    CountConflict("witness_conflict");
                    throw new WitnessConflictException("witness head conflict at sequence");
                }

                if (sequence != current.Sequence + 1)
                {
                    CountConflict("head_conflict");
                    throw new WitnessRollbackException("witness sequence gap refused");
                }

                previousDigest = current.Digest;
            }
            else if (sequence != 1)
            {
                CountConflict("head_conflict");
                throw new WitnessRollbackException("witness requires genesis sequence 1");
            }

            var payload = CanonValue.Object(
                ("schema", CanonValue.String(WitnessSchema)),
                ("stream_id", CanonValue.String(streamId)),
                ("sequence", CanonValue.Int(sequence)),
                ("digest", CanonValue.String(digest)),
                ("previous_digest", CanonValue.String(previousDigest)),
                ("anchor_id", CanonValue.String(_keyId)));
            CanonValue statement;
            try
            {
                statement = ProductionCommon.SignPayload(_keypair, payload, era: 0);
            }
            catch (CryptoException ex)
            {
                throw new WitnessException(ex.Message);
            }

            var receipt = CanonValue.Object(
                payload.ObjectValue
                    .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value))
                    .Append(new KeyValuePair<string, CanonValue>("statement", statement)));
            var nextStreams = new SortedDictionary<string, StreamEntry>(state.Streams, StringComparer.Ordinal)
            {
                [streamId] = new StreamEntry(sequence, digest, receipt),
            };
            Save(nextStreams);
            return receipt;
        });
    }

    private static string HostKey(string value) =>
        value.TrimEnd('.').ToLowerInvariant();

    private static string FormatUuid(byte[] bytes)
    {
        var hex = Bytes.BytesToHex(bytes);
        if (hex.Length != 32)
        {
            return hex;
        }

        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..32]}";
    }

    private static string RotUuid() => FormatUuid(Bytes.RandomBytes(16));

    private static string StringField(CanonValue obj, string key) =>
        obj.Kind == CanonKind.Object &&
        obj.ObjectValue.TryGetValue(key, out var value) &&
        value.Kind == CanonKind.String
            ? value.StringValue
            : string.Empty;

    private static bool IsAsciiAlphanumeric(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');

    private static bool IsToken(string? value)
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

    private void CountConflict(string label)
    {
        if (_metrics is null)
        {
            return;
        }

        try
        {
            _metrics.Inc("witness_conflicts_total", 1, label);
        }
        catch (MetricsException)
        {
            // Metrics must never turn a refusal into a different refusal.
        }
    }

    private WitnessState Load()
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(_path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new WitnessState(new SortedDictionary<string, StreamEntry>(StringComparer.Ordinal));
        }
        catch (Exception)
        {
            throw new WitnessException("witness state is unreadable");
        }

        var text = Encoding.UTF8.GetString(raw);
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
                throw new WitnessException("witness state is malformed");
            }

            throw new WitnessException("witness state is unreadable");
        }

        var fields = record.ObjectValue;
        if (fields.Count != 2 ||
            !fields.ContainsKey("schema") ||
            !fields.ContainsKey("streams") ||
            !string.Equals(StringField(record, "schema"), WitnessSchema, StringComparison.Ordinal) ||
            fields["streams"].Kind != CanonKind.Object)
        {
            throw new WitnessException("witness state is malformed");
        }

        var streams = new SortedDictionary<string, StreamEntry>(StringComparer.Ordinal);
        foreach (var pair in fields["streams"].ObjectValue)
        {
            var streamId = pair.Key;
            var rawEntry = pair.Value;
            if (!IsToken(streamId) || rawEntry.Kind != CanonKind.Object)
            {
                throw new WitnessException("witness state entry is malformed");
            }

            var entryFields = rawEntry.ObjectValue;
            if (!ProductionValues.TryIntFromValue(entryFields.GetValueOrDefault("sequence"), out var sequence) ||
                !entryFields.TryGetValue("receipt", out var receipt) ||
                receipt.Kind != CanonKind.Object)
            {
                throw new WitnessException("witness state entry is malformed");
            }

            var digest = StringField(rawEntry, "digest");
            if (sequence < 1 || !ProductionValues.IsHex64(digest))
            {
                throw new WitnessException("witness state entry is malformed");
            }

            streams[streamId] = new StreamEntry(sequence, digest, receipt);
        }

        return new WitnessState(streams);
    }

    private void Save(SortedDictionary<string, StreamEntry> streams)
    {
        var dir = Path.GetDirectoryName(_path) ?? ".";
        try
        {
            Directory.CreateDirectory(dir);
        }
        catch (Exception)
        {
            throw new WitnessException("witness state could not be saved");
        }

        var temp = $"{_path}.{RotUuid()}.tmp";
        var streamsValue = CanonValue.Object(streams.Select(pair =>
            new KeyValuePair<string, CanonValue>(
                pair.Key,
                CanonValue.Object(
                    ("sequence", CanonValue.Int(pair.Value.Sequence)),
                    ("digest", CanonValue.String(pair.Value.Digest)),
                    ("receipt", pair.Value.Receipt)))));
        var data = Canon.Dumps(CanonValue.Object(
            ("schema", CanonValue.String(WitnessSchema)),
            ("streams", streamsValue)));
        try
        {
            using (var stream = new FileStream(
                       temp,
                       FileMode.Create,
                       FileAccess.Write,
                       FileShare.None))
            {
                WriteAll.Sync(stream, Bytes.Utf8(data));
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, _path, overwrite: true);
            ProductionCommon.FsyncDirectory(dir);
            TryMakePrivate(_path);
        }
        catch (Exception)
        {
            TryDelete(temp);
            throw new WitnessException("witness state could not be saved");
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

    private static string LockPayload(DateTimeOffset now) =>
        Canon.Dumps(CanonValue.Object(
            ("pid", CanonValue.Int(Environment.ProcessId)),
            ("proc", CanonValue.String(ProcessToken)),
            ("token", CanonValue.String(RotUuid())),
            ("ts", CanonValue.Int(now.ToUnixTimeMilliseconds()))));

    private static bool TryPublishExclusive(string target, string payload)
    {
        var temp = $"{target}.{Environment.ProcessId}.{RotUuid()}.tmp";
        try
        {
            using (var stream = new FileStream(
                       temp,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None))
            {
                WriteAll.Sync(stream, Bytes.Utf8(payload));
                stream.Flush(flushToDisk: true);
            }

            try
            {
                File.Move(temp, target, overwrite: false);
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            TryDelete(temp);
        }
    }

    private string LockOwnerState(string text)
    {
        CanonValue record;
        try
        {
            record = Canon.Loads(text);
        }
        catch (CanonException)
        {
            return "dead";
        }

        if (!record.ObjectValue.TryGetValue("pid", out var rawPid) ||
            !ProductionValues.TryFiniteNumber(rawPid, out var pidNumber))
        {
            return "dead";
        }

        var pid = (long)pidNumber;
        if (pid == Environment.ProcessId)
        {
            var procMatches = record.ObjectValue.TryGetValue("proc", out var proc) &&
                              proc.Kind == CanonKind.String &&
                              string.Equals(proc.StringValue, ProcessToken, StringComparison.Ordinal);
            return procMatches ? "alive" : "dead";
        }

        return _processAlive(pid) ? "alive" : "dead";
    }

    private T WithFileLock<T>(Func<T> callback)
    {
        var lockPath = _path + ".lock.go";
        var reclaimPath = lockPath + ".reclaim";
        var lockDir = Path.GetDirectoryName(lockPath) ?? ".";
        try
        {
            Directory.CreateDirectory(lockDir);
        }
        catch (Exception)
        {
            throw new WitnessException("witness state lock could not be acquired");
        }

        var started = Stopwatch.GetTimestamp();
        var payload = LockPayload(_clock());
        while (true)
        {
            if (TryPublishExclusive(lockPath, payload))
            {
                break;
            }

            string? text = null;
            try
            {
                if (File.Exists(lockPath))
                {
                    text = Encoding.UTF8.GetString(File.ReadAllBytes(lockPath));
                }
            }
            catch (Exception)
            {
                text = null;
            }

            var stale = text is not null &&
                        string.Equals(LockOwnerState(text), "dead", StringComparison.Ordinal);
            if (stale)
            {
                var reclaimPayload = LockPayload(_clock());
                if (TryPublishExclusive(reclaimPath, reclaimPayload))
                {
                    try
                    {
                        if (File.Exists(lockPath))
                        {
                            var current = Encoding.UTF8.GetString(File.ReadAllBytes(lockPath));
                            if (string.Equals(current, text, StringComparison.Ordinal))
                            {
                                TryDelete(lockPath);
                            }
                        }
                    }
                    catch (Exception)
                    {
                        // Best effort reclaim.
                    }

                    try
                    {
                        if (File.Exists(reclaimPath) &&
                            string.Equals(
                                Encoding.UTF8.GetString(File.ReadAllBytes(reclaimPath)),
                                reclaimPayload,
                                StringComparison.Ordinal))
                        {
                            TryDelete(reclaimPath);
                        }
                    }
                    catch (Exception)
                    {
                        // Best effort reclaim.
                    }

                    continue;
                }

                var reclaimExists = File.Exists(reclaimPath);
                string? reclaimText = null;
                if (reclaimExists)
                {
                    try
                    {
                        reclaimText = Encoding.UTF8.GetString(File.ReadAllBytes(reclaimPath));
                    }
                    catch (Exception)
                    {
                        reclaimText = null;
                    }
                }

                if (reclaimText is not null)
                {
                    if (string.Equals(LockOwnerState(reclaimText), "dead", StringComparison.Ordinal))
                    {
                        TryDelete(reclaimPath);
                        continue;
                    }
                }
                else if (!reclaimExists)
                {
                    continue;
                }
            }

            if (Stopwatch.GetElapsedTime(started) > _lockTimeout)
            {
                throw new WitnessException("witness state lock could not be acquired");
            }

            Thread.Sleep(LockSleep);
        }

        try
        {
            return callback();
        }
        finally
        {
            try
            {
                if (File.Exists(lockPath) &&
                    string.Equals(
                        Encoding.UTF8.GetString(File.ReadAllBytes(lockPath)),
                        payload,
                        StringComparison.Ordinal))
                {
                    TryDelete(lockPath);
                }
            }
            catch (Exception)
            {
                // Lock release is best effort; the owner pid check protects reuse.
            }
        }
    }

    private sealed record StreamEntry(long Sequence, string Digest, CanonValue Receipt);

    private sealed class WitnessState
    {
        public WitnessState(SortedDictionary<string, StreamEntry> streams)
        {
            Streams = streams;
        }

        public SortedDictionary<string, StreamEntry> Streams { get; }
    }
}
