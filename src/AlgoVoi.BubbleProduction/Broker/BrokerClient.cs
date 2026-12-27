using System.Globalization;
using System.Net.Sockets;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

namespace AlgoVoi.BubbleProduction.Broker;

/// <summary>Maximum broker response bytes accepted by transports.</summary>
public static class BrokerClientLimits
{
    /// <summary>Maximum broker response bytes accepted by transports.</summary>
    public const int MaxBrokerResponseBytes = 131_072;

    /// <summary>Upper bound accepted for any configured timeout in seconds.</summary>
    public const double MaxTimeoutSeconds = 31_536_000.0;
}

/// <summary>Exchanges one canonical request mapping for a response mapping.</summary>
public interface IBrokerTransport
{
    /// <summary>Sends one signed request mapping and returns the decoded response mapping.</summary>
    CanonValue Exchange(CanonValue request);
}

/// <summary>In-process transport used by unit tests; no socket is opened.</summary>
public sealed class DirectTransport : IBrokerTransport
{
    private readonly BrokerEngine _engine;

    /// <summary>Constructs an in-process transport over <paramref name="engine"/>.</summary>
    public DirectTransport(BrokerEngine? engine)
    {
        _engine = engine ?? throw new BrokerException(
            BrokerErrorKind.Client,
            "direct transport requires a BrokerEngine");
    }

    /// <summary>Handles <paramref name="request"/> directly through the engine.</summary>
    public CanonValue Exchange(CanonValue request) => _engine.HandleRequest(request);
}

/// <summary>Configures <see cref="UnixTransport"/>.</summary>
public sealed class UnixTransportOptions
{
    /// <summary>Positive finite timeout in seconds; defaults to <c>5.0</c>.</summary>
    public double? Timeout { get; set; }
}

/// <summary>Transport client that talks to a broker over an AF_UNIX socket.</summary>
public sealed class UnixTransport : IBrokerTransport
{
    private readonly string _path;
    private readonly double _timeout;

    /// <summary>Validates configuration and constructs a socket transport.</summary>
    public UnixTransport(string socketPath, UnixTransportOptions? options = null)
    {
        var platformError = BrokerPlatform.SocketPlatformError();
        if (platformError is not null)
        {
            throw platformError;
        }

        _path = socketPath ?? throw new ArgumentNullException(nameof(socketPath));
        _timeout = PositiveTimeout(options?.Timeout);
    }

    /// <summary>Sends a canonical request frame and decodes the response.</summary>
    public CanonValue Exchange(CanonValue request)
    {
        byte[] payload;
        try
        {
            payload = Canon.CanonicalBytes(request);
        }
        catch (Exception)
        {
            throw BrokerException.Client("broker transport failed");
        }

        var output = new byte[payload.Length + 1];
        payload.CopyTo(output, 0);
        output[^1] = 0x0a;
        var deadline = DateTime.UtcNow.AddSeconds(_timeout);
        var raw = new List<byte>();
        try
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            socket.Connect(new UnixDomainSocketEndPoint(_path));
            var offset = 0;
            while (offset < output.Length)
            {
                var now = DateTime.UtcNow;
                if (now >= deadline)
                {
                    throw BrokerException.Client("broker transport failed");
                }

                socket.SendTimeout = TimeoutMilliseconds(deadline - now);
                int sent;
                try
                {
                    sent = socket.Send(output, offset, output.Length - offset, SocketFlags.None);
                }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.Interrupted)
                {
                    continue;
                }

                if (sent <= 0)
                {
                    throw BrokerException.Client("broker transport failed");
                }

                offset += sent;
            }

            var buffer = new byte[4096];
            while (true)
            {
                var now = DateTime.UtcNow;
                if (now >= deadline)
                {
                    throw BrokerException.Client("broker transport failed");
                }

                socket.ReceiveTimeout = TimeoutMilliseconds(deadline - now);
                int count;
                try
                {
                    count = socket.Receive(buffer, 0, buffer.Length, SocketFlags.None);
                }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.Interrupted)
                {
                    continue;
                }
                catch (Exception)
                {
                    throw BrokerException.Client("broker transport failed");
                }

                if (count == 0)
                {
                    break;
                }

                for (var i = 0; i < count; i++)
                {
                    raw.Add(buffer[i]);
                }

                var sawNewline = Array.IndexOf(buffer, (byte)0x0a, 0, count) >= 0;
                if (sawNewline || raw.Count > BrokerClientLimits.MaxBrokerResponseBytes)
                {
                    break;
                }
            }
        }
        catch (BrokerException)
        {
            throw;
        }
        catch (Exception)
        {
            throw BrokerException.Client("broker transport failed");
        }

        return BrokerClientCodec.DecodeClientResponse(raw.ToArray());
    }

    private static double PositiveTimeout(double? timeout)
    {
        if (!timeout.HasValue)
        {
            return 5.0;
        }

        var value = timeout.Value;
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
        {
            throw BrokerException.Client("timeout must be a positive finite number");
        }

        if (value > BrokerClientLimits.MaxTimeoutSeconds)
        {
            throw BrokerException.Client("timeout must not exceed 31536000 seconds");
        }

        return value;
    }

    private static int TimeoutMilliseconds(TimeSpan remaining)
    {
        var total = Math.Ceiling(remaining.TotalMilliseconds);
        if (total < 1.0)
        {
            return 1;
        }

        return total > int.MaxValue ? int.MaxValue : (int)total;
    }
}

/// <summary>Configures <see cref="BrokerClient"/>.</summary>
public sealed class BrokerClientOptions
{
    /// <summary>Caller token.</summary>
    public string CallerId { get; set; } = string.Empty;

    /// <summary>Caller hybrid key pair used to sign requests.</summary>
    public HybridKeyPair? CallerKeypair { get; set; }

    /// <summary>Pinned broker public key.</summary>
    public HybridPublicKey? BrokerPublic { get; set; }

    /// <summary>Pinned broker key fingerprint (64 lowercase hex).</summary>
    public string PinnedFingerprint { get; set; } = string.Empty;

    /// <summary>Optional transport; takes precedence over <see cref="Endpoint"/>.</summary>
    public IBrokerTransport? Transport { get; set; }

    /// <summary>Optional <c>unix://</c> endpoint used when <see cref="Transport"/> is absent.</summary>
    public string? Endpoint { get; set; }

    /// <summary>Clock returning Unix seconds; defaults to the system clock.</summary>
    public Func<long>? Clock { get; set; }

    /// <summary>Nonce factory; defaults to 32 random bytes as lowercase hex.</summary>
    public Func<string>? NonceFactory { get; set; }
}

/// <summary>Configures <see cref="BrokerClient.Request"/>.</summary>
public sealed class BrokerRequestOptions
{
    /// <summary>Signer key id requested from the broker.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Request body object.</summary>
    public CanonValue Body { get; set; } = CanonValue.Object();

    /// <summary>Optional algorithm override; defaults to the broker signing algorithm.</summary>
    public string? Algorithm { get; set; }
}

/// <summary>A pinned signed broker client.</summary>
public sealed class BrokerClient
{
    private readonly string _callerId;
    private readonly HybridKeyPair _callerKeypair;
    private readonly HybridPublicKey _brokerPublic;
    private readonly string _pinnedFingerprint;
    private readonly IBrokerTransport _transport;
    private readonly Func<long> _clock;
    private readonly Func<string> _nonceFactory;

    /// <summary>Validates configuration and constructs a broker client.</summary>
    public BrokerClient(BrokerClientOptions? options)
    {
        if (options is null)
        {
            throw BrokerException.Client("caller_id must be a bounded token");
        }

        if (!BrokerService.IsValidToken(options.CallerId))
        {
            throw BrokerException.Client("caller_id must be a bounded token");
        }

        if (options.CallerKeypair is null)
        {
            throw BrokerException.Client("caller_keypair must be a HybridKeyPair");
        }

        if (options.BrokerPublic is null)
        {
            throw BrokerException.Client("broker_public must be a HybridPublicKey");
        }

        if (!BrokerService.IsHex64(options.PinnedFingerprint))
        {
            throw BrokerException.Client("pinned fingerprint must be 64 lowercase hex");
        }

        var fingerprint = BrokerService.KeyFingerprint(options.BrokerPublic);
        if (!string.Equals(fingerprint, options.PinnedFingerprint, StringComparison.Ordinal))
        {
            throw BrokerException.Client("pinned broker key fingerprint mismatch");
        }

        IBrokerTransport transport;
        if (options.Transport is not null)
        {
            transport = options.Transport;
        }
        else
        {
            if (options.Endpoint is null || !options.Endpoint.StartsWith("unix://", StringComparison.Ordinal))
            {
                throw BrokerException.Client("a unix:// endpoint or transport is required");
            }

            transport = new UnixTransport(options.Endpoint["unix://".Length..]);
        }

        _callerId = options.CallerId;
        _callerKeypair = options.CallerKeypair;
        _brokerPublic = options.BrokerPublic;
        _pinnedFingerprint = options.PinnedFingerprint;
        _transport = transport;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _nonceFactory = options.NonceFactory ?? BrokerService.DefaultBrokerNonce;
    }

    /// <summary>Returns the configured caller identifier.</summary>
    public string CallerId => _callerId;

    /// <summary>Returns the configured broker key fingerprint.</summary>
    public string PinnedFingerprint => _pinnedFingerprint;

    /// <summary>Builds, signs and sends one broker operation request.</summary>
    public CanonValue Request(string operation, BrokerRequestOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!BrokerService.IsValidToken(operation))
        {
            throw BrokerException.Client("operation must be a bounded token");
        }

        if (!BrokerService.IsValidToken(options.KeyId))
        {
            throw BrokerException.Client("key_id must be a bounded token");
        }

        var algorithm = BrokerService.SignAlgorithm;
        if (options.Algorithm is not null)
        {
            if (!BrokerService.IsValidToken(options.Algorithm))
            {
                throw BrokerException.Client("algorithm must be a bounded token");
            }

            algorithm = options.Algorithm;
        }

        var body = options.Body;
        if (body is null)
        {
            throw BrokerException.Client("body is not canonicalizable");
        }

        byte[] bodyBytes;
        try
        {
            bodyBytes = Canon.CanonicalBytes(body);
        }
        catch (Exception)
        {
            throw BrokerException.Client("body is not canonicalizable");
        }

        if (bodyBytes.Length > BrokerService.MaxBodyBytes)
        {
            throw BrokerException.Client("body is too large");
        }

        var nonce = _nonceFactory() ?? string.Empty;
        if (!BrokerService.IsHex64(nonce))
        {
            throw BrokerException.Client("nonce must be 64 lowercase hex");
        }

        var bodyDigest = EraKdf.Sha256Hex(bodyBytes);
        var payload = CanonValue.Object(
            ("protocol", CanonValue.String(BrokerService.ProtocolId)),
            ("caller_id", CanonValue.String(_callerId)),
            ("operation", CanonValue.String(operation)),
            ("key_id", CanonValue.String(options.KeyId)),
            ("algorithm", CanonValue.String(algorithm)),
            ("nonce", CanonValue.String(nonce)),
            ("created_at", CanonValue.Int(_clock())),
            ("body", body),
            ("body_digest", CanonValue.String(bodyDigest)));
        CanonValue request;
        try
        {
            request = ProductionCommon.SignPayload(_callerKeypair, payload, 0);
        }
        catch (Exception)
        {
            throw BrokerException.Client("broker transport failed");
        }

        CanonValue response;
        try
        {
            response = _transport.Exchange(request);
        }
        catch (BrokerException error) when (error.IsClient)
        {
            throw;
        }
        catch (Exception)
        {
            throw BrokerException.Client("broker transport failed");
        }

        if (!BrokerService.HasExactKeys(response, BrokerService.StatementKeys))
        {
            throw BrokerException.Auth("broker response has an unexpected shape");
        }

        if (!ProductionCommon.VerifySignedStatement(response, _brokerPublic, 0))
        {
            throw BrokerException.Auth("broker response signature is invalid");
        }

        if (!response.ObjectValue.TryGetValue("payload", out var responsePayloadValue))
        {
            throw BrokerException.Auth("broker response payload has an unexpected shape");
        }

        if (!BrokerService.HasExactKeys(responsePayloadValue, BrokerService.ResponsePayloadKeys))
        {
            throw BrokerException.Auth("broker response payload has an unexpected shape");
        }

        if (!BrokerService.TryGetString(responsePayloadValue, "protocol", out var responseProtocol) ||
            !string.Equals(responseProtocol, BrokerService.ProtocolId, StringComparison.Ordinal))
        {
            throw BrokerException.Auth("broker response protocol mismatch");
        }

        string expectedDigest;
        try
        {
            expectedDigest = ProductionCommon.PayloadDigest(payload);
        }
        catch (Exception)
        {
            throw BrokerException.Auth("broker response does not bind this request");
        }

        if (!BrokerService.TryGetString(responsePayloadValue, "request_digest", out var requestDigest) ||
            !string.Equals(requestDigest, expectedDigest, StringComparison.Ordinal))
        {
            throw BrokerException.Auth("broker response does not bind this request");
        }

        if (!responsePayloadValue.ObjectValue.TryGetValue("ok", out var okValue) ||
            okValue.Kind != CanonKind.Bool)
        {
            throw BrokerException.Auth("broker response ok is not boolean");
        }

        if (!responsePayloadValue.ObjectValue.TryGetValue("result", out var resultValue) ||
            resultValue.Kind != CanonKind.Object)
        {
            throw BrokerException.Auth("broker response result is not an object");
        }

        if (!responsePayloadValue.ObjectValue.TryGetValue("error", out var errorValue) ||
            errorValue.Kind != CanonKind.String)
        {
            throw BrokerException.Auth("broker response error is not a string");
        }

        if (!responsePayloadValue.ObjectValue.TryGetValue("created_at", out var createdAtValue) ||
            !ProductionValues.TryStrictIntFromValue(createdAtValue, out _))
        {
            throw BrokerException.Auth("broker response timestamp is invalid");
        }

        return responsePayloadValue;
    }
}

/// <summary>Shared decoding helpers for the broker client transports.</summary>
public static class BrokerClientCodec
{
    /// <summary>
    /// Decodes a framed broker response line, mapping refusals to
    /// <see cref="BrokerErrorKind.Auth"/>.
    /// </summary>
    public static CanonValue DecodeClientResponse(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (raw.Length > BrokerClientLimits.MaxBrokerResponseBytes)
        {
            throw BrokerException.Auth("broker response is too large");
        }

        var newline = Array.IndexOf(raw, (byte)0x0a);
        var line = newline >= 0 ? raw.AsSpan(0, newline) : raw.AsSpan();
        if (line.Length == 0)
        {
            throw BrokerException.Auth("broker returned no response");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(line);
        }
        catch (DecoderFallbackException)
        {
            throw BrokerException.Auth("broker response is not JSON");
        }

        CanonValue value;
        try
        {
            value = Canon.Loads(text);
        }
        catch (CanonException error) when
            (string.Equals(error.Message, "top level JSON value must be an object", StringComparison.Ordinal))
        {
            throw BrokerException.Auth("broker response is not an object");
        }
        catch (CanonException)
        {
            throw BrokerException.Auth("broker response is not JSON");
        }

        if (value.Kind != CanonKind.Object)
        {
            throw BrokerException.Auth("broker response is not an object");
        }

        return value;
    }
}
