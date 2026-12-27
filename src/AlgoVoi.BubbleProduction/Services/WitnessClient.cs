using System.Text;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Transport;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Witness client configuration or transport refusal.</summary>
public sealed class WitnessClientException : WitnessException
{
    /// <summary>Constructs a client refusal.</summary>
    public WitnessClientException(string message) : base(message)
    {
    }
}

/// <summary>Configures <see cref="WitnessClient"/>.</summary>
public sealed class WitnessClientOptions
{
    /// <summary>Expected server name; defaults to the host.</summary>
    public string? ServerName { get; set; }

    /// <summary>Trusted CA certificate PEM file.</summary>
    public string CaFile { get; set; } = string.Empty;

    /// <summary>Client certificate chain PEM file.</summary>
    public string CertFile { get; set; } = string.Empty;

    /// <summary>Client private key PEM file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Pinned witness hybrid public key.</summary>
    public HybridPublicKey? AnchorPublic { get; set; }

    /// <summary>Caller token presented to the witness.</summary>
    public string CallerId { get; set; } = string.Empty;

    /// <summary>Positive finite exchange timeout seconds; defaults to <c>5.0</c>.</summary>
    public double? Timeout { get; set; }

    /// <summary>
    /// Explicit revocation checker; defaults to the policy derived from
    /// <see cref="CaFile"/> (<c>&lt;ca_file&gt;.crl</c>).
    /// </summary>
    public ITlsRevocationChecker? Revocation { get; set; }

    /// <summary>
    /// Optional options for the derived revocation policy (for example a clock
    /// for deterministic validation). Ignored when <see cref="Revocation"/> is
    /// set; the system clock and defaults are used when omitted.
    /// </summary>
    public TlsRevocationPolicyOptions? RevocationOptions { get; set; }
}

/// <summary>
/// Authenticated TLS 1.3 client for a separately operated witness anchor. The
/// client pins one witness public key, requires a mutual-auth TLS 1.3
/// connection, runs the mandatory revocation checker after the handshake,
/// bounds every exchange by a total deadline and a maximum response size, and
/// verifies that every returned receipt binds the stream, sequence and digest
/// requested.
/// </summary>
public sealed class WitnessClient
{
    /// <summary>Witness RPC schema identifier.</summary>
    public const string WitnessRpcSchema = "bubble-production-witness-rpc-v1";

    /// <summary>Maximum witness response bytes accepted by the client.</summary>
    public const int MaxWitnessResponseBytes = 32_768;

    /// <summary>Default client exchange timeout in seconds.</summary>
    public const double DefaultWitnessClientTimeout = 5.0;

    private readonly string _host;
    private readonly int _port;
    private readonly string _serverName;
    private readonly string _caFile;
    private readonly string _certFile;
    private readonly string _keyFile;
    private readonly string _callerId;
    private readonly HybridPublicKey _anchorPublic;
    private readonly double _timeout;
    private readonly ITlsRevocationChecker _revocation;

    /// <summary>Validates configuration, loads TLS material and resolves revocation.</summary>
    public WitnessClient(string host, int port, WitnessClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var hostValue = WitnessClientValidation.RequireExactString(host, "host");
        var portValue = WitnessClientValidation.RequirePort(port, "port", allowZero: false);
        var serverName = options.ServerName is null
            ? hostValue
            : WitnessClientValidation.RequireExactString(options.ServerName, "server_name");
        var caFile = WitnessClientValidation.RequirePath(options.CaFile, "ca_file");
        var certFile = WitnessClientValidation.RequirePath(options.CertFile, "certfile");
        var keyFile = WitnessClientValidation.RequirePrivateKeyPath(options.KeyFile, "keyfile");
        var anchorPublic = options.AnchorPublic;
        if (anchorPublic is null)
        {
            throw new WitnessClientException("anchor_public must be a HybridPublicKey");
        }

        var callerId = WitnessClientValidation.RequireToken(options.CallerId, "caller_id");
        var timeout = WitnessClientValidation.RequireTimeout(
            options.Timeout ?? DefaultWitnessClientTimeout,
            "timeout");
        try
        {
            var material = TlsMaterial.LoadClientMaterial(caFile, certFile, keyFile);
            material.Release();
        }
        catch (Exception)
        {
            throw new WitnessClientException("witness TLS client configuration failed");
        }

        ITlsRevocationChecker revocation;
        try
        {
            revocation = TlsRevocation.WitnessRevocationForCa(options.Revocation, caFile, options.RevocationOptions);
        }
        catch (Exception)
        {
            throw new WitnessClientException("witness TLS client revocation configuration failed");
        }

        _host = hostValue;
        _port = portValue;
        _serverName = serverName;
        _caFile = caFile;
        _certFile = certFile;
        _keyFile = keyFile;
        _callerId = callerId;
        _anchorPublic = anchorPublic;
        _timeout = timeout;
        _revocation = revocation;
    }

    /// <summary>Returns the pinned witness public key.</summary>
    public HybridPublicKey AnchorPublic => _anchorPublic;

    /// <summary>Returns the configured caller identifier.</summary>
    public string CallerId => _callerId;

    /// <summary>
    /// Decodes a raw witness response line, failing closed on every malformed
    /// shape.
    /// </summary>
    public static CanonValue DecodeWitnessResponse(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (raw.Length > MaxWitnessResponseBytes)
        {
            throw new WitnessClientException("witness response is too large");
        }

        var newline = Array.IndexOf(raw, (byte)0x0a);
        var line = newline >= 0 ? raw.AsSpan(0, newline) : raw.AsSpan();
        if (line.Length == 0)
        {
            throw new WitnessClientException("witness returned no response");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(line);
        }
        catch (DecoderFallbackException)
        {
            throw new WitnessClientException("witness response is not JSON");
        }

        CanonValue response;
        try
        {
            response = Canon.Loads(text);
        }
        catch (CanonException ex) when (ex.Message == "top level JSON value must be an object")
        {
            throw new WitnessClientException("witness response is not an object");
        }
        catch (Exception)
        {
            throw new WitnessClientException("witness response is not JSON");
        }

        var fields = response.ObjectValue;
        if (!fields.TryGetValue("schema", out var schema) ||
            schema.Kind != CanonKind.String ||
            !string.Equals(schema.StringValue, WitnessRpcSchema, StringComparison.Ordinal))
        {
            throw new WitnessClientException("witness response schema is invalid");
        }

        if (!fields.TryGetValue("ok", out var ok) || ok.Kind != CanonKind.Bool)
        {
            throw new WitnessClientException("witness response outcome is invalid");
        }

        if (ok.BoolValue)
        {
            if (!BrokerService.HasExactKeys(response, "schema", "ok", "receipt"))
            {
                throw new WitnessClientException("witness response has an unexpected shape");
            }

            if (!fields.TryGetValue("receipt", out var receipt) ||
                (receipt.Kind != CanonKind.Null && receipt.Kind != CanonKind.Object))
            {
                throw new WitnessClientException("witness receipt is not an object");
            }

            return response;
        }

        if (!BrokerService.HasExactKeys(response, "schema", "ok", "error"))
        {
            throw new WitnessClientException("witness response has an unexpected shape");
        }

        if (!fields.TryGetValue("error", out var error) || error.Kind != CanonKind.String)
        {
            throw new WitnessClientException("witness error is invalid");
        }

        var errorText = error.StringValue;
        if (errorText.Length == 0 || ProductionValues.CodePointCount(errorText) > 255)
        {
            throw new WitnessClientException("witness error is invalid");
        }

        throw new WitnessClientException("witness refused request");
    }

    /// <summary>Sends one canonical request mapping and returns the raw response bytes.</summary>
    public byte[] ExchangeRaw(CanonValue request)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] payload;
        try
        {
            payload = Canon.CanonicalBytes(request);
        }
        catch (Exception)
        {
            throw new WitnessClientException("witness TLS transport failed");
        }

        var data = new byte[payload.Length + 1];
        payload.CopyTo(data, 0);
        data[^1] = 0x0a;
        var config = new TlsClientChannelConfig
        {
            Host = _host,
            Port = _port,
            ServerName = _serverName,
            CaFile = _caFile,
            CertFile = _certFile,
            KeyFile = _keyFile,
            Timeout = _timeout,
            MaxResponseBytes = MaxWitnessResponseBytes,
            StopAtNewline = true,
        };
        try
        {
            return TlsChannel.Exchange(config, data, _revocation);
        }
        catch (Exception)
        {
            throw new WitnessClientException("witness TLS transport failed");
        }
    }

    /// <summary>Sends one canonical request mapping and decodes the response.</summary>
    public CanonValue Exchange(CanonValue request) => DecodeWitnessResponse(ExchangeRaw(request));

    /// <summary>Submits an anchor RPC and verifies the receipt binding.</summary>
    public CanonValue Anchor(string streamId, long sequence, string digest)
    {
        var request = CanonValue.Object(
            ("schema", CanonValue.String(WitnessRpcSchema)),
            ("operation", CanonValue.String("anchor")),
            ("caller_id", CanonValue.String(_callerId)),
            ("stream_id", CanonValue.String(streamId)),
            ("sequence", CanonValue.Int(sequence)),
            ("digest", CanonValue.String(digest)));
        var response = Exchange(request);
        var receipt = response.ObjectValue.TryGetValue("receipt", out var value) ? value : null;
        return VerifyReceipt(receipt, streamId, sequence, digest);
    }

    /// <summary>Fetches the current stream receipt, or <c>null</c> when absent.</summary>
    public CanonValue? Checkpoint(string streamId)
    {
        var request = CanonValue.Object(
            ("schema", CanonValue.String(WitnessRpcSchema)),
            ("operation", CanonValue.String("checkpoint")),
            ("caller_id", CanonValue.String(_callerId)),
            ("stream_id", CanonValue.String(streamId)));
        var response = Exchange(request);
        if (!response.ObjectValue.TryGetValue("receipt", out var receipt) ||
            receipt.Kind == CanonKind.Null)
        {
            return null;
        }

        return VerifyReceipt(receipt, streamId, null, null);
    }

    private CanonValue VerifyReceipt(
        CanonValue? receipt,
        string streamId,
        long? sequence,
        string? digest)
    {
        if (receipt is null || receipt.Kind != CanonKind.Object)
        {
            throw new WitnessClientException("witness receipt is not an object");
        }

        if (!Witness.VerifyReceiptObject(receipt, _anchorPublic))
        {
            throw new WitnessClientException("witness receipt is invalid");
        }

        var fields = receipt.ObjectValue;
        if (!fields.TryGetValue("stream_id", out var streamValue) ||
            streamValue.Kind != CanonKind.String ||
            !string.Equals(streamValue.StringValue, streamId, StringComparison.Ordinal))
        {
            throw new WitnessClientException("witness receipt does not bind request");
        }

        if (sequence.HasValue)
        {
            if (!fields.TryGetValue("sequence", out var sequenceValue) ||
                !ProductionValues.TryIntFromValue(sequenceValue, out var sequenceNumber) ||
                sequenceNumber != sequence.Value)
            {
                throw new WitnessClientException("witness receipt does not bind request");
            }
        }

        if (digest is not null)
        {
            if (!fields.TryGetValue("digest", out var digestValue) ||
                digestValue.Kind != CanonKind.String ||
                !string.Equals(digestValue.StringValue, digest, StringComparison.Ordinal))
            {
                throw new WitnessClientException("witness receipt does not bind request");
            }
        }

        return receipt;
    }
}

/// <summary>Shared configuration validation for the witness client and service.</summary>
internal static class WitnessClientValidation
{
    public static string RequireExactString(string? value, string name)
    {
        if (string.IsNullOrEmpty(value) ||
            ProductionValues.CodePointCount(value) > 255 ||
            !string.Equals(value, value.Trim(), StringComparison.Ordinal) ||
            value.Any(character => character < 0x20 || character == 0x7f))
        {
            throw new WitnessClientException(
                $"{name} must be a bounded string without control characters");
        }

        return value;
    }

    public static string RequireToken(string? value, string name)
    {
        if (!BrokerService.IsValidToken(value))
        {
            throw new WitnessClientException($"{name} must be a bounded token");
        }

        return value!;
    }

    public static string RequirePath(string? path, string name)
    {
        WitnessClientException Invalid() =>
            new($"{name} must name an existing file");
        if (string.IsNullOrEmpty(path))
        {
            throw Invalid();
        }

        try
        {
            if (!File.Exists(path) || Directory.Exists(path))
            {
                throw Invalid();
            }

            var info = new FileInfo(path);
            if (info.LinkTarget is not null)
            {
                throw Invalid();
            }

            var attributes = info.Attributes;
            if ((attributes & FileAttributes.Directory) != 0 ||
                (attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw Invalid();
            }
        }
        catch (WitnessClientException)
        {
            throw;
        }
        catch (Exception)
        {
            throw Invalid();
        }

        return path;
    }

    public static string RequirePrivateKeyPath(string? path, string name)
    {
        var resolved = RequirePath(path, name);
        if (!PrivateKeyModeOk(resolved))
        {
            throw new WitnessClientException($"{name} must be owner-only");
        }

        return resolved;
    }

    public static int RequirePort(int value, string name, bool allowZero)
    {
        var lower = allowZero ? 0 : 1;
        if (value < lower || value > 65_535)
        {
            throw new WitnessClientException($"{name} is out of range");
        }

        return value;
    }

    public static double RequireTimeout(double value, string name)
    {
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
        {
            throw new WitnessClientException($"{name} must be a positive finite number");
        }

        if (value > TlsDer.MaxTimeoutSeconds)
        {
            throw new WitnessClientException($"{name} must not exceed 31536000 seconds");
        }

        return value;
    }

    private static bool PrivateKeyModeOk(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            var mode = File.GetUnixFileMode(path);
            return (mode & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) == 0;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
