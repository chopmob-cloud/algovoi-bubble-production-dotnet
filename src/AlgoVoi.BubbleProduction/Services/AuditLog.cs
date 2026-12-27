using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Base refusal for the durable audit log.</summary>
public class AuditException : Exception
{
    /// <summary>Constructs a base audit refusal.</summary>
    public AuditException(string message) : base(message)
    {
    }
}

/// <summary>Raised when the external anchor did not accept or authenticate the audit head.</summary>
public sealed class AuditAnchorException : AuditException
{
    /// <summary>Constructs an anchor refusal.</summary>
    public AuditAnchorException(string message) : base(message)
    {
    }
}

/// <summary>One append request for <see cref="AuditLog.Append"/>.</summary>
public sealed class AuditEntry
{
    /// <summary>Lowercase record type token (<c>^[a-z][a-z0-9_]{0,63}$</c>).</summary>
    public string RecordType { get; set; } = string.Empty;

    /// <summary>Caller token.</summary>
    public string Caller { get; set; } = string.Empty;

    /// <summary>Operation token.</summary>
    public string Operation { get; set; } = string.Empty;

    /// <summary>Key identifier token.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Algorithm token.</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>64 lowercase hex request digest.</summary>
    public string RequestDigest { get; set; } = string.Empty;

    /// <summary>Outcome token.</summary>
    public string Outcome { get; set; } = string.Empty;

    /// <summary>Optional 64 lowercase hex message digest or empty.</summary>
    public string MessageDigest { get; set; } = string.Empty;
}

/// <summary>
/// Read-only view over an external anchor owner (for example a witness)
/// consulted for head alignment when the log loads.
/// </summary>
public interface IAuditHeadOwner
{
    /// <summary>
    /// Returns the owner's head object (<c>{sequence, digest, ...}</c>) for
    /// <paramref name="streamId"/>, or <c>null</c> when absent. Throwing a
    /// witness or I/O exception reports an unreadable owner; any other
    /// exception is treated as an owner crash (panic) and reported with the
    /// <c>audit anchor head panicked: </c> prefix.
    /// </summary>
    CanonValue? Head(string streamId);
}

/// <summary>Configures <see cref="AuditLog"/>.</summary>
public sealed class AuditLogOptions
{
    /// <summary>
    /// Anchor callback; required. Receives the stream id, sequence and digest
    /// and returns the anchor receipt object. Throw
    /// <see cref="AuditAnchorException"/> for an already-classified anchor
    /// refusal; any other exception is wrapped with the
    /// <c>audit anchor failed: </c> prefix.
    /// </summary>
    public Func<string, long, string, CanonValue>? Anchor { get; set; }

    /// <summary>Verification key for witness receipts when no verifier is supplied.</summary>
    public HybridPublicKey? AnchorPublic { get; set; }

    /// <summary>Optional receipt verifier; takes precedence over <see cref="AnchorPublic"/>.</summary>
    public Func<CanonValue, bool>? AnchorVerifier { get; set; }

    /// <summary>Optional anchor owner whose head is checked for alignment on load.</summary>
    public IAuditHeadOwner? AnchorOwner { get; set; }

    /// <summary>Stream identifier; <c>null</c> or an empty string selects <c>broker-audit</c>.</summary>
    public string? StreamId { get; set; }

    /// <summary>Clock returning Unix seconds; defaults to the system clock.</summary>
    public Func<long>? Clock { get; set; }

    /// <summary>Policy version; <c>null</c> or an empty string selects the default.</summary>
    public string? PolicyVersion { get; set; }

    /// <summary>Broker version; <c>null</c> or an empty string selects the default.</summary>
    public string? BrokerVersion { get; set; }

    /// <summary>Optional metrics registry for chain and anchor failures.</summary>
    public ProductionMetrics? Metrics { get; set; }

    /// <summary>
    /// Injectable pending-file removal hook used to exercise pending-cleanup
    /// failures. Throw on failure; missing files are ignored by default.
    /// </summary>
    public Action<string>? RemoveFile { get; set; }
}

/// <summary>
/// Durable append-only signed hash-chained audit log with fail-closed
/// anchoring. Each record is a hybrid-signed statement over a canonical payload
/// carrying the sequence, previous hash, caller, operation, key, request digest
/// and outcome. Records are written and fsynced, then the head is anchored
/// before <see cref="Append"/> returns; if anchoring fails the record is rolled
/// back by truncation. A pending anchor file documents an in-flight append
/// across crashes and is recovered on reload.
/// </summary>
public sealed class AuditLog
{
    /// <summary>Audit record schema identifier.</summary>
    public const string AuditSchema = "bubble-production-audit-v1";

    /// <summary>Default broker version recorded in each payload.</summary>
    public const string DefaultBrokerVersion = "0.1.0";

    /// <summary>Default policy version recorded in each payload.</summary>
    public const string DefaultPolicyVersion = "bubble-production-profile-v1";

    /// <summary>Genesis previous-hash value (64 zero characters).</summary>
    public const string GenesisHash =
        "0000000000000000000000000000000000000000000000000000000000000000";

    private const string CanonNonObjectMessage = "top level JSON value must be an object";

    private static readonly HashSet<string> RecordKeys = new(StringComparer.Ordinal)
    {
        "payload",
        "suite_id",
        "era",
        "classical_signature",
        "pqc_signature",
        "record_hash",
    };

    private readonly object _gate = new();
    private readonly HybridKeyPair _keypair;
    private readonly HybridPublicKey _public;
    private readonly string _path;
    private readonly Func<string, long, string, CanonValue> _anchor;
    private readonly IAuditHeadOwner? _anchorOwner;
    private readonly HybridPublicKey? _anchorPublic;
    private readonly Func<CanonValue, bool>? _anchorVerifier;
    private readonly string _streamId;
    private readonly Func<long> _clock;
    private readonly string _policyVersion;
    private readonly string _brokerVersion;
    private readonly ProductionMetrics? _metrics;
    private readonly Action<string> _removeFile;
    private long _sequence;
    private string _head = GenesisHash;

    /// <summary>Validates options, loads and verifies an existing log.</summary>
    public AuditLog(string path, HybridKeyPair? keypair, AuditLogOptions? options)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (options is null)
        {
            throw new AuditException("audit anchor callback is required");
        }

        _metrics = options.Metrics;
        if (keypair is null)
        {
            throw new AuditException("audit keypair must be a HybridKeyPair");
        }

        if (options.Anchor is null)
        {
            throw new AuditException("audit anchor callback is required");
        }

        var streamId = string.IsNullOrEmpty(options.StreamId) ? "broker-audit" : options.StreamId!;
        RequireToken(streamId, "stream_id");
        var policyVersion = string.IsNullOrEmpty(options.PolicyVersion)
            ? DefaultPolicyVersion
            : options.PolicyVersion!;
        RequireToken(policyVersion, "policy_version");
        var brokerVersion = string.IsNullOrEmpty(options.BrokerVersion)
            ? DefaultBrokerVersion
            : options.BrokerVersion!;
        RequireToken(brokerVersion, "broker_version");

        _keypair = keypair;
        _public = keypair.Public;
        _path = Path.GetFullPath(path);
        _anchor = options.Anchor;
        _anchorOwner = options.AnchorOwner;
        _anchorPublic = options.AnchorPublic;
        _anchorVerifier = options.AnchorVerifier;
        _streamId = streamId;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _policyVersion = policyVersion;
        _brokerVersion = brokerVersion;
        _removeFile = options.RemoveFile ?? DefaultRemoveFile;

        if (File.Exists(_path))
        {
            IReadOnlyList<CanonValue> records;
            try
            {
                records = ReadAndVerify();
            }
            catch (AuditException)
            {
                CountChainFailure();
                throw;
            }

            if (records.Count > 0)
            {
                var last = records[^1];
                var payload = last.ObjectValue["payload"];
                if (ProductionValues.TryIntFromValue(payload.ObjectValue.GetValueOrDefault("sequence"), out var seq))
                {
                    _sequence = seq;
                }

                if (payload.ObjectValue.TryGetValue("_record_hash", out var hash) &&
                    hash.Kind == CanonKind.String)
                {
                    _head = hash.StringValue;
                }
            }

            lock (_gate)
            {
                RecoverPending();
            }
        }

        CheckWitnessAlignment();
    }

    /// <summary>Returns the audit signing public key.</summary>
    public HybridPublicKey KeypairPublic => _public;

    /// <summary>Returns the configured stream identifier.</summary>
    public string StreamId => _streamId;

    /// <summary>Returns the local sequence and head hash.</summary>
    public (long Sequence, string Head) Head()
    {
        lock (_gate)
        {
            return (_sequence, _head);
        }
    }

    /// <summary>Returns the hex SHA-256 of the canonical payload.</summary>
    public static string RecordHash(CanonValue payload)
    {
        if (payload.Kind != CanonKind.Object)
        {
            throw new AuditException("statement payload must be a dict");
        }

        return EraKdf.Sha256Hex(Canon.CanonicalBytes(payload));
    }

    /// <summary>Reports whether <paramref name="value"/> is 64 lowercase hex characters.</summary>
    public static bool IsHex64(string? value) => ProductionValues.IsHex64(value);

    /// <summary>Re-verifies the whole chain against the in-memory head.</summary>
    public IReadOnlyList<CanonValue> Verify()
    {
        lock (_gate)
        {
            IReadOnlyList<CanonValue> records;
            try
            {
                records = ReadAndVerify();
            }
            catch (AuditException)
            {
                CountChainFailure();
                throw;
            }

            if (records.Count != _sequence)
            {
                CountChainFailure();
                throw new AuditException("audit log truncation detected");
            }

            var lastHash = records.Count > 0
                ? StringField(records[^1], "record_hash") ?? string.Empty
                : GenesisHash;
            if (!string.Equals(lastHash, _head, StringComparison.Ordinal))
            {
                CountChainFailure();
                throw new AuditException("audit head mismatch");
            }

            return records;
        }
    }

    /// <summary>Re-anchors the current local head.</summary>
    public void ReconcileAnchor()
    {
        lock (_gate)
        {
            EnsureAnchorCurrent(_sequence, _head);
        }
    }

    /// <summary>Writes, fsyncs and anchors one audit record.</summary>
    public CanonValue Append(AuditEntry? entry)
    {
        if (entry is null)
        {
            throw new AuditException("record_type must be a lowercase token");
        }

        RequireRecordType(entry.RecordType);
        RequireToken(entry.Caller, "caller");
        RequireToken(entry.Operation, "operation");
        RequireToken(entry.KeyId, "key_id");
        RequireToken(entry.Algorithm, "algorithm");
        RequireToken(entry.Outcome, "outcome");
        RequireHex64(entry.RequestDigest, "request_digest", allowEmpty: false);
        RequireHex64(entry.MessageDigest, "message_digest", allowEmpty: true);
        var timestamp = _clock();
        if (timestamp < 0)
        {
            throw new AuditException("audit timestamp must be a non-negative int");
        }

        lock (_gate)
        {
            RecoverPending();
            var sequence = _sequence + 1;
            var payload = CanonValue.Object(
                ("schema", CanonValue.String(AuditSchema)),
                ("version", CanonValue.Int(1)),
                ("sequence", CanonValue.Int(sequence)),
                ("previous_hash", CanonValue.String(_head)),
                ("timestamp", CanonValue.Int(timestamp)),
                ("record_type", CanonValue.String(entry.RecordType)),
                ("caller", CanonValue.String(entry.Caller)),
                ("operation", CanonValue.String(entry.Operation)),
                ("key_id", CanonValue.String(entry.KeyId)),
                ("algorithm", CanonValue.String(entry.Algorithm)),
                ("request_digest", CanonValue.String(entry.RequestDigest)),
                ("message_digest", CanonValue.String(entry.MessageDigest)),
                ("outcome", CanonValue.String(entry.Outcome)),
                ("policy_version", CanonValue.String(_policyVersion)),
                ("broker_version", CanonValue.String(_brokerVersion)));
            CanonValue statement;
            try
            {
                statement = ProductionCommon.SignPayload(_keypair, payload, era: 0);
            }
            catch (CryptoException ex)
            {
                throw new AuditException(ex.Message);
            }

            var digest = RecordHash(payload);
            var recordFields = statement.ObjectValue
                .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value))
                .Append(new KeyValuePair<string, CanonValue>("record_hash", CanonValue.String(digest)));
            var record = CanonValue.Object(recordFields);
            var line = Bytes.ConcatBytes(Canon.CanonicalBytes(record), Bytes.Utf8("\n"));

            var dir = Path.GetDirectoryName(_path) ?? ".";
            try
            {
                Directory.CreateDirectory(dir);
            }
            catch (Exception)
            {
                throw new AuditAnchorException("audit log could not be written");
            }

            long size = 0;
            try
            {
                var info = new FileInfo(_path);
                if (info.Exists)
                {
                    size = info.Length;
                }
            }
            catch (Exception)
            {
                size = 0;
            }

            WritePending(line, sequence, digest);
            try
            {
                using var stream = new FileStream(
                    _path,
                    FileMode.Append,
                    FileAccess.Write,
                    FileShare.ReadWrite);
                TryMakePrivate(_path);
                WriteAll.Sync(stream, line);
                stream.Flush(flushToDisk: true);
            }
            catch (Exception ex)
            {
                TruncateTo(dir, size);
                ClearPending(ignoreFailure: true);
                throw new AuditException(ex.Message);
            }

            ProductionCommon.FsyncDirectory(dir);

            try
            {
                var receipt = InvokeAnchor(_streamId, sequence, digest);
                ValidateAnchor(receipt, _streamId, sequence, digest);
            }
            catch (Exception ex)
            {
                CountAnchorFailure();
                TruncateTo(dir, size);
                ClearPending(ignoreFailure: true);
                if (ex is AuditAnchorException)
                {
                    throw;
                }

                throw new AuditAnchorException($"audit anchor failed: {ex.Message}");
            }

            _sequence = sequence;
            _head = digest;
            ClearPending(ignoreFailure: false);
            return record;
        }
    }

    private static void DefaultRemoveFile(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    private static string? StringField(CanonValue obj, string key) =>
        obj.Kind == CanonKind.Object &&
        obj.ObjectValue.TryGetValue(key, out var value) &&
        value.Kind == CanonKind.String
            ? value.StringValue
            : null;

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

    private static bool IsRecordType(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        if (!(value[0] >= 'a' && value[0] <= 'z'))
        {
            return false;
        }

        for (var i = 1; i < value.Length; i++)
        {
            var c = value[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            {
                return false;
            }
        }

        return true;
    }

    private static void RequireToken(string? value, string name)
    {
        if (!IsToken(value))
        {
            throw new AuditException($"{name} must be a bounded token");
        }
    }

    private static void RequireHex64(string? value, string name, bool allowEmpty)
    {
        if (allowEmpty && value == string.Empty)
        {
            return;
        }

        if (!ProductionValues.IsHex64(value))
        {
            throw new AuditException($"{name} must be 64 lowercase hex characters");
        }
    }

    private static void RequireRecordType(string? value)
    {
        if (!IsRecordType(value))
        {
            throw new AuditException("record_type must be a lowercase token");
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

    private string PendingPath() => _path + ".pending";

    private void CountChainFailure()
    {
        if (_metrics is null)
        {
            return;
        }

        try
        {
            _metrics.Inc("audit_chain_failures_total", 1, "audit_chain_failure");
        }
        catch (MetricsException)
        {
            // Metrics must never turn a refusal into a different refusal.
        }
    }

    private void CountAnchorFailure()
    {
        if (_metrics is null)
        {
            return;
        }

        try
        {
            _metrics.Inc("anchor_failures_total", 1, "anchor_failure");
        }
        catch (MetricsException)
        {
            // Metrics must never turn a refusal into a different refusal.
        }
    }

    private List<CanonValue> ReadLines()
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(_path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return [];
        }
        catch (Exception)
        {
            throw new AuditException("audit log is unreadable");
        }

        var text = Encoding.UTF8.GetString(raw)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n');
        var lines = text.Split('\n').ToList();
        if (lines.Count > 0 && lines[^1].Length == 0)
        {
            lines.RemoveAt(lines.Count - 1);
        }

        var records = new List<CanonValue>(lines.Count);
        for (var i = 0; i < lines.Count; i++)
        {
            var lineNumber = i + 1;
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                throw new AuditException($"audit log line {lineNumber} is blank");
            }

            try
            {
                records.Add(Canon.Loads(line));
            }
            catch (CanonException ex)
            {
                if (string.Equals(ex.Message, CanonNonObjectMessage, StringComparison.Ordinal))
                {
                    throw new AuditException($"audit log line {lineNumber} is not an object");
                }

                throw new AuditException($"audit log line {lineNumber} is not JSON");
            }
        }

        return records;
    }

    private List<CanonValue> ReadAndVerify()
    {
        var records = ReadLines();
        var previous = GenesisHash;
        for (var index = 0; index < records.Count; index++)
        {
            var expectedSequence = index + 1;
            var record = records[index];
            if (record.Kind != CanonKind.Object)
            {
                throw new AuditException("audit record has an unexpected shape");
            }

            var fields = record.ObjectValue;
            if (fields.Count != RecordKeys.Count || !fields.Keys.All(RecordKeys.Contains))
            {
                throw new AuditException("audit record has an unexpected shape");
            }

            if (fields["payload"].Kind != CanonKind.Object)
            {
                throw new AuditException("audit record payload is not an object");
            }

            var payload = fields["payload"];
            if (!string.Equals(StringField(payload, "schema"), AuditSchema, StringComparison.Ordinal))
            {
                throw new AuditException("audit record schema is not supported");
            }

            if (!ProductionValues.TryIntFromValue(
                    payload.ObjectValue.GetValueOrDefault("sequence"),
                    out var sequence) ||
                sequence != expectedSequence)
            {
                throw new AuditException("audit sequence is not contiguous");
            }

            if (!string.Equals(StringField(payload, "previous_hash"), previous, StringComparison.Ordinal))
            {
                throw new AuditException("audit previous hash mismatch");
            }

            var recordHashText = StringField(record, "record_hash") ?? string.Empty;
            string computed;
            try
            {
                computed = RecordHash(payload);
            }
            catch (AuditException)
            {
                throw new AuditException("audit record hash mismatch");
            }

            if (!string.Equals(recordHashText, computed, StringComparison.Ordinal))
            {
                throw new AuditException("audit record hash mismatch");
            }

            var statementFields = fields
                .Where(pair => !string.Equals(pair.Key, "record_hash", StringComparison.Ordinal))
                .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value));
            var statement = CanonValue.Object(statementFields);
            if (!ProductionCommon.VerifySignedStatement(statement, _public, expectedEra: 0))
            {
                throw new AuditException("audit record signature is invalid");
            }

            var withHash = payload.ObjectValue
                .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value))
                .Append(new KeyValuePair<string, CanonValue>(
                    "_record_hash",
                    CanonValue.String(recordHashText)));
            var rewritten = fields
                .Select(pair => new KeyValuePair<string, CanonValue>(
                    pair.Key,
                    string.Equals(pair.Key, "payload", StringComparison.Ordinal)
                        ? CanonValue.Object(withHash)
                        : pair.Value));
            records[index] = CanonValue.Object(rewritten);
            previous = recordHashText;
        }

        return records;
    }

    private CanonValue InvokeAnchor(string streamId, long sequence, string digest)
    {
        try
        {
            return _anchor(streamId, sequence, digest);
        }
        catch (AuditAnchorException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new AuditAnchorException($"audit anchor failed: {ex.Message}");
        }
    }

    private void ValidateAnchor(CanonValue receipt, string streamId, long sequence, string digest)
    {
        if (receipt is null || receipt.Kind != CanonKind.Object)
        {
            throw new AuditAnchorException("anchor receipt must be a mapping");
        }

        var fields = receipt.ObjectValue;
        if (!string.Equals(
                StringField(receipt, "stream_id"),
                streamId,
                StringComparison.Ordinal))
        {
            throw new AuditAnchorException("anchor receipt stream mismatch");
        }

        if (!ProductionValues.TryIntFromValue(
                fields.GetValueOrDefault("sequence"),
                out var receiptSequence) ||
            receiptSequence != sequence)
        {
            throw new AuditAnchorException("anchor receipt sequence mismatch");
        }

        if (!string.Equals(StringField(receipt, "digest"), digest, StringComparison.Ordinal))
        {
            throw new AuditAnchorException("anchor receipt digest mismatch");
        }

        var anchorId = StringField(receipt, "anchor_id");
        if (!IsToken(anchorId))
        {
            throw new AuditAnchorException("anchor receipt id is invalid");
        }

        bool verified;
        if (_anchorVerifier is not null)
        {
            try
            {
                verified = _anchorVerifier(receipt);
            }
            catch (Exception)
            {
                verified = false;
            }
        }
        else if (_anchorPublic is not null)
        {
            try
            {
                verified = Witness.VerifyReceiptObject(receipt, _anchorPublic);
            }
            catch (Exception)
            {
                verified = false;
            }
        }
        else
        {
            throw new AuditAnchorException("anchor receipt verification key is unavailable");
        }

        if (!verified)
        {
            throw new AuditAnchorException("anchor receipt signature is invalid");
        }
    }

    private void ClearPending(bool ignoreFailure)
    {
        var pending = PendingPath();
        try
        {
            _removeFile(pending);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            // A missing pending file is already clear.
        }
        catch (Exception)
        {
            if (!ignoreFailure)
            {
                throw new AuditAnchorException("audit pending anchor file could not be cleared");
            }

            return;
        }

        ProductionCommon.FsyncDirectory(Path.GetDirectoryName(_path) ?? ".");
    }

    private void WritePending(byte[] line, long sequence, string digest)
    {
        var pending = PendingPath();
        var lineText = Encoding.UTF8.GetString(line);
        var data = Canon.Dumps(CanonValue.Object(
            ("sequence", CanonValue.Int(sequence)),
            ("digest", CanonValue.String(digest)),
            ("line", CanonValue.String(lineText))));
        var dir = Path.GetDirectoryName(pending) ?? ".";
        var temp = pending + ".tmp";
        try
        {
            Directory.CreateDirectory(dir);
            using (var stream = new FileStream(
                       temp,
                       FileMode.Create,
                       FileAccess.Write,
                       FileShare.None))
            {
                WriteAll.Sync(stream, Bytes.Utf8(data));
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, pending, overwrite: true);
            TryMakePrivate(pending);
            ProductionCommon.FsyncDirectory(dir);
        }
        catch (Exception)
        {
            TryDelete(temp);
            throw new AuditAnchorException("audit pending anchor file could not be written");
        }
    }

    private void RecoverPending()
    {
        var pending = PendingPath();
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(pending);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return;
        }
        catch (Exception)
        {
            throw new AuditAnchorException("audit pending anchor file is unreadable");
        }

        var text = Encoding.UTF8.GetString(raw);
        CanonValue record;
        try
        {
            record = Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            if (string.Equals(ex.Message, CanonNonObjectMessage, StringComparison.Ordinal))
            {
                throw new AuditAnchorException("audit pending anchor file is malformed");
            }

            throw new AuditAnchorException("audit pending anchor file is unreadable");
        }

        var fields = record.ObjectValue;
        if (fields.Count != 3 ||
            !fields.ContainsKey("digest") ||
            !fields.ContainsKey("line") ||
            !fields.ContainsKey("sequence"))
        {
            throw new AuditAnchorException("audit pending anchor file is malformed");
        }

        if (!ProductionValues.TryIntFromValue(fields["sequence"], out var sequence))
        {
            throw new AuditAnchorException("audit pending anchor file is malformed");
        }

        var digest = StringField(record, "digest") ?? string.Empty;
        var line = StringField(record, "line");
        if (line is null || !ProductionValues.IsHex64(digest) || !line.EndsWith('\n'))
        {
            throw new AuditAnchorException("audit pending anchor file is malformed");
        }

        if (sequence != _sequence && sequence != _sequence + 1)
        {
            throw new AuditAnchorException("audit pending anchor sequence does not follow local head");
        }

        if (sequence == _sequence && !string.Equals(digest, _head, StringComparison.Ordinal))
        {
            throw new AuditAnchorException("audit pending anchor does not match local head");
        }

        CanonValue lineRecord;
        try
        {
            lineRecord = Canon.Loads(line);
        }
        catch (CanonException ex)
        {
            if (string.Equals(ex.Message, CanonNonObjectMessage, StringComparison.Ordinal))
            {
                throw new AuditAnchorException("audit pending anchor line does not match digest");
            }

            throw new AuditAnchorException("audit pending anchor line is not JSON");
        }

        if (!string.Equals(StringField(lineRecord, "record_hash"), digest, StringComparison.Ordinal))
        {
            throw new AuditAnchorException("audit pending anchor line does not match digest");
        }

        var receipt = InvokeAnchor(_streamId, sequence, digest);
        ValidateAnchor(receipt, _streamId, sequence, digest);

        if (sequence == _sequence + 1)
        {
            var dir = Path.GetDirectoryName(_path) ?? ".";
            try
            {
                Directory.CreateDirectory(dir);
                using var stream = new FileStream(
                    _path,
                    FileMode.Append,
                    FileAccess.Write,
                    FileShare.ReadWrite);
                WriteAll.Sync(stream, Bytes.Utf8(line));
                stream.Flush(flushToDisk: true);
            }
            catch (Exception)
            {
                throw new AuditAnchorException("audit pending anchor line could not be appended");
            }

            ProductionCommon.FsyncDirectory(dir);
            _sequence = sequence;
            _head = digest;
        }

        ClearPending(ignoreFailure: false);
    }

    private void CheckWitnessAlignment()
    {
        if (_anchorOwner is null)
        {
            return;
        }

        CanonValue? remote;
        try
        {
            remote = _anchorOwner.Head(_streamId);
        }
        catch (Exception ex) when (ex is WitnessException or IOException or UnauthorizedAccessException)
        {
            throw new AuditAnchorException($"audit anchor head could not be read: {ex.Message}");
        }
        catch (Exception ex)
        {
            throw new AuditAnchorException($"audit anchor head panicked: {ex.Message}");
        }

        if (remote is null)
        {
            if (_sequence != 0)
            {
                throw new AuditAnchorException("audit anchor has no head for a non-empty local log");
            }

            return;
        }

        if (remote.Kind != CanonKind.Object)
        {
            throw new AuditAnchorException("audit anchor head is malformed");
        }

        var seq = ProductionValues.TryIntFromValue(
            remote.ObjectValue.GetValueOrDefault("sequence"),
            out var remoteSequence)
            ? remoteSequence
            : (long?)null;
        var digest = StringField(remote, "digest");
        if (seq is null || digest is null)
        {
            throw new AuditAnchorException("audit anchor head is malformed");
        }

        if (seq.Value != _sequence || !string.Equals(digest, _head, StringComparison.Ordinal))
        {
            throw new AuditAnchorException("audit anchor head does not match local audit head");
        }
    }

    private void EnsureAnchorCurrent(long sequence, string head)
    {
        if (sequence == 0)
        {
            return;
        }

        try
        {
            var receipt = InvokeAnchor(_streamId, sequence, head);
            ValidateAnchor(receipt, _streamId, sequence, head);
        }
        catch (AuditAnchorException)
        {
            CountAnchorFailure();
            throw;
        }
        catch (Exception ex)
        {
            CountAnchorFailure();
            throw new AuditAnchorException($"audit anchor failed: {ex.Message}");
        }
    }

    private void TruncateTo(string dir, long size)
    {
        try
        {
            using var stream = new FileStream(
                _path,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.ReadWrite);
            stream.SetLength(size);
            stream.Flush(flushToDisk: true);
            ProductionCommon.FsyncDirectory(dir);
        }
        catch (Exception)
        {
            // Rollback truncation is best effort, matching the references.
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
}
