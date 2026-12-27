using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>
/// Isolated ceremony worker (stdin JSON, stdout JSON). The worker reconstructs
/// the root only for the duration of one requested operation, never accepts a
/// root-return action, and returns only scoped material. Software memory wiping
/// is best effort; this is not HSM equivalence.
/// </summary>
public static class CeremonyWorker
{
    /// <summary>Worker marker argument dispatched by an embedding binary.</summary>
    public const string WorkerMarker = "--algovoi-ceremony-worker";

    private const string CeremonySchema = "bubble-production-ceremony-request-v1";
    private const string FallbackOutput = "{\"error\":\"ceremony worker failed\",\"ok\":false,\"result\":{}}";

    private static bool IsAllowedAction(string? action) =>
        action is "derive_era_key" or "seal" or "open";

    private static CeremonyWorkerException CwErr(string message) => new(message);

    /// <summary>Executes one worker request payload and returns <c>{error, ok, result}</c>.</summary>
    public static CanonValue RunWorkerRequest(CanonValue? payload)
    {
        try
        {
            var result = RunWorkerInner(payload);
            return CanonValue.Object(
                ("error", CanonValue.String(string.Empty)),
                ("ok", CanonValue.Bool(true)),
                ("result", result));
        }
        catch (Exception ex)
        {
            return ErrorOutput(ex.Message);
        }
    }

    /// <summary>Renders a worker output mapping as sorted JSON.</summary>
    public static string WorkerOutputJson(CanonValue? output)
    {
        try
        {
            var fields = new List<(string Key, CanonValue Value)>();
            if (output is not null && output.Kind == CanonKind.Object)
            {
                foreach (var key in new[] { "error", "ok", "result" })
                {
                    if (output.ObjectValue.TryGetValue(key, out var value))
                    {
                        fields.Add((key, value));
                    }
                }
            }

            return Canon.Dumps(CanonValue.Object(fields.ToArray()));
        }
        catch (Exception)
        {
            return FallbackOutput;
        }
    }

    /// <summary>Runs the stdin/stdout worker protocol over raw byte streams.</summary>
    public static int CeremonyWorkerMain(Stream input, Stream output)
    {
        byte[] raw;
        try
        {
            using var buffer = new MemoryStream();
            input.CopyTo(buffer);
            raw = buffer.ToArray();
        }
        catch (Exception)
        {
            WriteLine(output, WorkerOutputJson(ErrorOutput("invalid worker input: read failed")));
            return 1;
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            WriteLine(output, WorkerOutputJson(ErrorOutput("invalid worker input: invalid utf8")));
            return 1;
        }

        CanonValue payloadValue;
        try
        {
            payloadValue = Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            WriteLine(output, WorkerOutputJson(ErrorOutput($"invalid worker input: {ex.Message}")));
            return 1;
        }

        var result = RunWorkerRequest(payloadValue);
        var ok = result.ObjectValue.TryGetValue("ok", out var okValue) &&
                 okValue.Kind == CanonKind.Bool &&
                 okValue.BoolValue;
        WriteLine(output, WorkerOutputJson(result));
        return ok ? 0 : 1;
    }

    /// <summary>Runs the stdin/stdout worker protocol over text readers and writers.</summary>
    public static int CeremonyWorkerMain(TextReader input, TextWriter output)
    {
        string text;
        try
        {
            text = input.ReadToEnd();
        }
        catch (Exception)
        {
            output.WriteLine(WorkerOutputJson(ErrorOutput("invalid worker input: read failed")));
            output.Flush();
            return 1;
        }

        CanonValue payloadValue;
        try
        {
            payloadValue = Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            output.WriteLine(WorkerOutputJson(ErrorOutput($"invalid worker input: {ex.Message}")));
            output.Flush();
            return 1;
        }

        var result = RunWorkerRequest(payloadValue);
        var ok = result.ObjectValue.TryGetValue("ok", out var okValue) &&
                 okValue.Kind == CanonKind.Bool &&
                 okValue.BoolValue;
        output.WriteLine(WorkerOutputJson(result));
        output.Flush();
        return ok ? 0 : 1;
    }

    /// <summary>Runs the worker protocol against the process standard streams.</summary>
    public static int CeremonyWorkerMain() =>
        CeremonyWorkerMain(Console.OpenStandardInput(), Console.OpenStandardOutput());

    /// <summary>
    /// Dispatches the worker when started with the worker marker argument.
    /// Returns whether the argument was handled and the resulting exit code.
    /// </summary>
    public static (bool Handled, int ExitCode) RunCeremonyWorkerCli(IReadOnlyList<string> args)
    {
        if (args.Count == 0 || !string.Equals(args[0], WorkerMarker, StringComparison.Ordinal))
        {
            return (false, 0);
        }

        return (true, CeremonyWorkerMain());
    }

    private static void WriteLine(Stream output, string line)
    {
        try
        {
            var bytes = Bytes.Utf8(line + "\n");
            output.Write(bytes, 0, bytes.Length);
            output.Flush();
        }
        catch (Exception)
        {
            // Standard output failures end the worker after the protocol attempt.
        }
    }

    private static CanonValue ErrorOutput(string message)
    {
        var text = string.IsNullOrEmpty(message) ? "ceremony worker failed" : message;
        return CanonValue.Object(
            ("error", CanonValue.String(text)),
            ("ok", CanonValue.Bool(false)),
            ("result", CanonValue.Object()));
    }

    private static CanonValue RunWorkerInner(CanonValue? payload)
    {
        if (payload is null ||
            payload.Kind != CanonKind.Object ||
            payload.ObjectValue.Count != 2 ||
            !payload.ObjectValue.ContainsKey("request") ||
            !payload.ObjectValue.ContainsKey("operation"))
        {
            throw CwErr("worker payload must contain request and operation");
        }

        var request = payload.ObjectValue["request"];
        var operation = payload.ObjectValue["operation"];
        if (request.Kind != CanonKind.Object || operation.Kind != CanonKind.Object)
        {
            throw CwErr("worker request and operation must be objects");
        }

        var action = StringField(request, "action");
        if (!IsAllowedAction(action))
        {
            throw CwErr("unsupported ceremony action");
        }

        if (!string.Equals(StringField(request, "schema"), CeremonySchema, StringComparison.Ordinal))
        {
            throw CwErr("ceremony request schema mismatch");
        }

        if (!request.ObjectValue.TryGetValue("root_commitment", out var rootCommitmentRaw) ||
            rootCommitmentRaw.Kind != CanonKind.String ||
            !ProductionValues.IsHex64(rootCommitmentRaw.StringValue))
        {
            throw CwErr("root_commitment must be 64 lowercase hex");
        }

        var rootCommitment = rootCommitmentRaw.StringValue;
        if (!ProductionValues.TryIntFromValue(
                request.ObjectValue.GetValueOrDefault("target_era"),
                out var targetEra) ||
            targetEra < 1 ||
            targetEra > BubbleLife.LifeMaxEpoch)
        {
            throw CwErr("target_era is out of range");
        }

        var suiteId = StringField(request, "suite_id");
        var purpose = StringField(request, "purpose");
        if (suiteId.Length == 0 || purpose.Length == 0)
        {
            throw CwErr("suite_id and purpose are required");
        }

        if (!operation.ObjectValue.TryGetValue("metadata", out var metadataRaw) ||
            metadataRaw.Kind != CanonKind.Object)
        {
            throw CwErr("operation metadata must be an object");
        }

        if (!string.Equals(StringField(metadataRaw, "root_commitment"), rootCommitment, StringComparison.Ordinal))
        {
            throw CwErr("root commitment mismatch");
        }

        if (!operation.ObjectValue.TryGetValue("shards", out var shardsRaw) ||
            shardsRaw.Kind != CanonKind.Array ||
            shardsRaw.ArrayValue.Count == 0)
        {
            throw CwErr("operation shards are required");
        }

        var shards = new List<byte[]>();
        foreach (var encodedRaw in shardsRaw.ArrayValue)
        {
            if (encodedRaw.Kind != CanonKind.String)
            {
                throw CwErr("shard encoding must be a string");
            }

            var shard = DecodeBase64Strict(encodedRaw.StringValue);
            if (shard is null)
            {
                throw CwErr("shard encoding is invalid");
            }

            shards.Add(shard);
        }

        var habitat = HexBytes(operation.ObjectValue.GetValueOrDefault("habitat"), "habitat");
        var habitatDigest = HexBytes(operation.ObjectValue.GetValueOrDefault("habitat_digest"), "habitat_digest");
        var mlkemCtDigest = HexBytes(operation.ObjectValue.GetValueOrDefault("mlkem_ct_digest"), "mlkem_ct_digest");
        if (habitatDigest.Length != 32 || mlkemCtDigest.Length != 32)
        {
            throw CwErr("ERA KDF digests must be 32 bytes");
        }

        CustodyMetadata metadata;
        try
        {
            metadata = EraCustody.ValidateMetadataObject(metadataRaw);
        }
        catch (CustodyException ex)
        {
            throw CwErr(ex.MessageText);
        }

        var custody = new RootCustody(shards, metadata);
        try
        {
            custody.Enter();
        }
        catch (CustodyException ex)
        {
            throw CwErr(ex.MessageText);
        }

        try
        {
            switch (action)
            {
                case "derive_era_key":
                {
                    byte[] key;
                    try
                    {
                        key = custody.DeriveEraKey(suiteId, targetEra, habitatDigest, mlkemCtDigest, purpose);
                    }
                    catch (CustodyException ex)
                    {
                        throw CwErr(ex.MessageText);
                    }

                    return CanonValue.Object(("era_key", CanonValue.String(Bytes.BytesToHex(key))));
                }

                case "seal":
                {
                    var plaintext = HexBytes(operation.ObjectValue.GetValueOrDefault("plaintext"), "plaintext");
                    var storePath = VaultStorePath(operation, "seal");
                    byte[] blob;
                    try
                    {
                        blob = EraVault.SealWithShares(
                            plaintext,
                            storePath,
                            shards,
                            metadata,
                            targetEra,
                            habitat);
                    }
                    catch (Exception ex)
                    {
                        throw CwErr(ex.Message);
                    }

                    return CanonValue.Object(("blob", CanonValue.String(Bytes.BytesToHex(blob))));
                }

                case "open":
                {
                    var blob = HexBytes(operation.ObjectValue.GetValueOrDefault("blob"), "blob");
                    var storePath = VaultStorePath(operation, "open");
                    byte[] plaintext;
                    try
                    {
                        plaintext = custody.Open(blob, targetEra, habitat);
                    }
                    catch (CustodyException ex) when (ex.Kind == CustodyErrorKind.Life)
                    {
                        try
                        {
                            plaintext = EraVault.OpenWithShares(
                                blob,
                                storePath,
                                shards,
                                metadata,
                                targetEra,
                                habitat);
                        }
                        catch (Exception inner)
                        {
                            throw CwErr(inner.Message);
                        }
                    }
                    catch (CustodyException ex)
                    {
                        throw CwErr(ex.MessageText);
                    }

                    return CanonValue.Object(("plaintext", CanonValue.String(Bytes.BytesToHex(plaintext))));
                }

                default:
                    throw CwErr("unsupported ceremony action");
            }
        }
        finally
        {
            custody.Exit();
        }
    }

    private static string VaultStorePath(CanonValue operation, string action)
    {
        if (operation.ObjectValue.TryGetValue("vault_store", out var storeRaw) &&
            storeRaw.Kind == CanonKind.String &&
            storeRaw.StringValue.Length > 0 &&
            !storeRaw.StringValue.Contains('\0'))
        {
            return storeRaw.StringValue;
        }

        throw CwErr($"vault_store is required for {action}");
    }

    private static byte[] HexBytes(CanonValue? value, string name)
    {
        if (value is null || value.Kind != CanonKind.String)
        {
            throw CwErr($"{name} must be lowercase hex");
        }

        var text = value.StringValue;
        if (text.Length % 2 != 0)
        {
            throw CwErr($"{name} must be lowercase hex");
        }

        foreach (var c in text)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                throw CwErr($"{name} must be lowercase hex");
            }
        }

        try
        {
            return Bytes.HexToBytes(text);
        }
        catch (BytesException)
        {
            throw CwErr($"{name} must be lowercase hex");
        }
    }

    private static bool ValidBase64Shape(string encoded)
    {
        if (encoded.Length % 4 != 0)
        {
            return false;
        }

        if (encoded.Length == 0)
        {
            return true;
        }

        var groups = encoded.Length / 4;
        for (var group = 0; group < groups - 1; group++)
        {
            for (var i = 0; i < 4; i++)
            {
                if (!IsBase64Char(encoded[(group * 4) + i]))
                {
                    return false;
                }
            }
        }

        var last = encoded.Length - 4;
        var a = encoded[last];
        var b = encoded[last + 1];
        var c = encoded[last + 2];
        var d = encoded[last + 3];
        if (d == '=' && c == '=')
        {
            return IsBase64Char(a) && IsBase64Char(b);
        }

        if (d == '=')
        {
            return IsBase64Char(a) && IsBase64Char(b) && IsBase64Char(c);
        }

        return IsBase64Char(a) && IsBase64Char(b) && IsBase64Char(c) && IsBase64Char(d);
    }

    private static bool IsBase64Char(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '+' || c == '/';

    private static byte[]? DecodeBase64Strict(string encoded)
    {
        if (!ValidBase64Shape(encoded))
        {
            return null;
        }

        try
        {
            return Convert.FromBase64String(encoded);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string StringField(CanonValue obj, string key) =>
        obj.Kind == CanonKind.Object &&
        obj.ObjectValue.TryGetValue(key, out var value) &&
        value.Kind == CanonKind.String
            ? value.StringValue
            : string.Empty;
}
