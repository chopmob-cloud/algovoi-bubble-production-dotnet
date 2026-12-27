using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Transport;

namespace AlgoVoi.BubbleProduction.Services;

/// <summary>Witness service configuration or lifecycle refusal.</summary>
public sealed class WitnessServiceException : WitnessException
{
    /// <summary>Constructs a service refusal.</summary>
    public WitnessServiceException(string message) : base(message)
    {
    }
}

/// <summary>One validated witness RPC request.</summary>
public sealed class DecodedWitnessRequest
{
    /// <summary>RPC schema identifier.</summary>
    public string Schema { get; init; } = string.Empty;

    /// <summary><c>anchor</c> or <c>checkpoint</c>.</summary>
    public string Operation { get; init; } = string.Empty;

    /// <summary>Caller token bound to the peer certificate common name.</summary>
    public string CallerId { get; init; } = string.Empty;

    /// <summary>Stream token.</summary>
    public string StreamId { get; init; } = string.Empty;

    /// <summary>Sequence for <c>anchor</c>; <c>0</c> for <c>checkpoint</c>.</summary>
    public long Sequence { get; init; }

    /// <summary>Digest for <c>anchor</c>; empty for <c>checkpoint</c>.</summary>
    public string Digest { get; init; } = string.Empty;
}

/// <summary>Configures <see cref="WitnessTlsServer"/>.</summary>
public sealed class WitnessTlsServerOptions
{
    /// <summary>Server certificate chain PEM file.</summary>
    public string CertFile { get; set; } = string.Empty;

    /// <summary>Server private key PEM file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Trusted client CA certificate PEM file.</summary>
    public string ClientCaFile { get; set; } = string.Empty;

    /// <summary>Caller tokens allowed to connect.</summary>
    public List<string> AllowedCallers { get; set; } = new();

    /// <summary>Optional per-caller stream grants.</summary>
    public Dictionary<string, List<string>>? StreamGrants { get; set; }

    /// <summary>Maximum request bytes; defaults to 4096 (bound 1..=4096).</summary>
    public long? MaxRequestBytes { get; set; }

    /// <summary>Request deadline seconds; defaults to <c>5.0</c>.</summary>
    public double? RequestTimeout { get; set; }

    /// <summary>Maximum concurrent connections; defaults to 16 (bound 1..=128).</summary>
    public long? MaxConnections { get; set; }

    /// <summary>
    /// Explicit revocation checker; defaults to the policy derived from
    /// <see cref="ClientCaFile"/> (<c>&lt;client_ca_file&gt;.crl</c>).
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
/// TLS 1.3 mutual-auth witness listener over one durable store. The listener
/// pins TLS 1.3, requires and verifies client certificates against the
/// configured client CA, disables session tickets, runs the mandatory
/// revocation checker for every client certificate, bounds the connection
/// slots, request bytes and total request deadline, and enforces the caller
/// allowlist plus per-caller stream grants.
/// </summary>
public sealed class WitnessTlsServer : IDisposable
{
    /// <summary>Maximum witness request bytes.</summary>
    public const int MaxWitnessRequestBytes = 4_096;

    /// <summary>Maximum concurrent witness TLS connections.</summary>
    public const int MaxWitnessConnections = 128;

    /// <summary>Default request deadline seconds.</summary>
    public const double DefaultRequestTimeoutSeconds = 5.0;

    /// <summary>Default maximum concurrent connections.</summary>
    public const int DefaultMaxConnections = 16;

    private readonly Witness _witness;
    private readonly string _host;
    private readonly int _port;
    private readonly int _maxRequestBytes;
    private readonly double _requestTimeout;
    private readonly int _maxConnections;
    private readonly ITlsRevocationChecker _revocation;
    private readonly HashSet<string> _allowedCallers;
    private readonly Dictionary<string, HashSet<string>> _streamGrants;
    private readonly X509Certificate2Collection _clientRoots;
    private readonly X509Certificate2 _serverCertificate;
    private readonly SslStreamCertificateContext _serverCertificateContext;
    private readonly object _gate = new();
    private readonly object _witnessLock = new();
    private readonly HashSet<TcpClient> _connections = new();

    private TcpListener? _listener;
    private Thread? _acceptThread;
    private int _actualPort = -1;
    private int _slots;
    private int _activeWorkers;
    private long _nextId = 1;
    private bool _stopping;
    private bool _disposed;

    /// <summary>Validates configuration, loads TLS material and resolves revocation.</summary>
    public WitnessTlsServer(Witness? witness, string host, int port, WitnessTlsServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (witness is null)
        {
            throw new WitnessServiceException("witness must be a Witness");
        }

        _witness = witness;
        _host = RequireExactString(host, "host");
        _port = RequirePort(port, "port");
        var certFile = RequirePath(options.CertFile, "certfile");
        var keyFile = RequirePrivateKeyPath(options.KeyFile, "keyfile");
        var clientCaFile = RequirePath(options.ClientCaFile, "client_ca_file");

        var allowedCallers = new HashSet<string>(StringComparer.Ordinal);
        if (options.AllowedCallers is null || options.AllowedCallers.Count == 0)
        {
            throw new WitnessServiceException("allowed_callers must not be empty");
        }

        foreach (var caller in options.AllowedCallers)
        {
            allowedCallers.Add(RequireToken(caller, "allowed_callers"));
        }

        var streamGrants = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        if (options.StreamGrants is not null)
        {
            foreach (var pair in options.StreamGrants)
            {
                var callerToken = RequireToken(pair.Key, "stream_grants");
                if (!allowedCallers.Contains(callerToken))
                {
                    throw new WitnessServiceException("stream_grants caller is not allowed");
                }

                var set = new HashSet<string>(StringComparer.Ordinal);
                foreach (var stream in pair.Value ?? new List<string>())
                {
                    set.Add(RequireToken(stream, "stream_grants"));
                }

                streamGrants[callerToken] = set;
            }
        }

        _maxRequestBytes = RequireIntBound(
            options.MaxRequestBytes ?? MaxWitnessRequestBytes,
            "max_request_bytes",
            1,
            MaxWitnessRequestBytes);
        _requestTimeout = RequireTimeout(
            options.RequestTimeout ?? DefaultRequestTimeoutSeconds,
            "request_timeout");
        _maxConnections = RequireIntBound(
            options.MaxConnections ?? DefaultMaxConnections,
            "max_connections",
            1,
            MaxWitnessConnections);

        X509Certificate2? serverCertificate = null;
        X509Certificate2Collection clientRoots;
        SslStreamCertificateContext serverContext;
        try
        {
            var certPem = File.ReadAllBytes(certFile);
            var keyPem = File.ReadAllBytes(keyFile);
            var clientCaPem = File.ReadAllBytes(clientCaFile);
            clientRoots = TlsMaterial.LoadRoots(clientCaPem);
            serverCertificate = TlsMaterial.LoadServerCertificate(certPem, keyPem);
            serverContext = SslStreamCertificateContext.Create(serverCertificate, null, offline: true);
        }
        catch (Exception)
        {
            if (serverCertificate is not null)
            {
                TlsMaterial.Release(serverCertificate);
                serverCertificate.Dispose();
            }

            throw new WitnessServiceException("witness TLS server configuration failed");
        }

        ITlsRevocationChecker revocation;
        try
        {
            revocation = TlsRevocation.WitnessRevocationForCa(
                options.Revocation,
                clientCaFile,
                options.RevocationOptions);
        }
        catch (Exception)
        {
            TlsMaterial.Release(serverCertificate);
            serverCertificate.Dispose();
            throw new WitnessServiceException("witness TLS server revocation configuration failed");
        }

        _serverCertificate = serverCertificate;
        _clientRoots = clientRoots;
        _serverCertificateContext = serverContext;
        _revocation = revocation;
        _allowedCallers = allowedCallers;
        _streamGrants = streamGrants;
    }

    /// <summary>Optional metrics registry surfaced for the launcher's metrics server.</summary>
    public ProductionMetrics? Metrics { get; set; }

    /// <summary>Returns the bound port, or an error when not started.</summary>
    public int Port
    {
        get
        {
            lock (_gate)
            {
                if (_actualPort < 0)
                {
                    throw new WitnessServiceException("witness TLS server is not started");
                }

                return _actualPort;
            }
        }
    }

    /// <summary>Returns the number of currently occupied connection slots.</summary>
    public int ActiveConnections
    {
        get
        {
            lock (_gate)
            {
                return _slots;
            }
        }
    }

    /// <summary>Validates a raw request line and caller binding.</summary>
    public static DecodedWitnessRequest? DecodeWitnessRequest(byte[] raw, string peerCommonName)
    {
        if (raw is null || raw.Length > MaxWitnessRequestBytes)
        {
            return null;
        }

        var newline = Array.IndexOf(raw, (byte)0x0a);
        var line = newline >= 0 ? raw.AsSpan(0, newline) : raw.AsSpan();
        if (line.Length == 0)
        {
            return null;
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(line);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }

        CanonValue request;
        try
        {
            request = Canon.Loads(text);
        }
        catch (Exception)
        {
            return null;
        }

        var fields = request.ObjectValue;
        if (!fields.TryGetValue("schema", out var schema) ||
            schema.Kind != CanonKind.String ||
            !string.Equals(schema.StringValue, WitnessClient.WitnessRpcSchema, StringComparison.Ordinal))
        {
            return null;
        }

        if (!fields.TryGetValue("operation", out var operationValue) ||
            operationValue.Kind != CanonKind.String ||
            !fields.TryGetValue("caller_id", out var callerValue) ||
            callerValue.Kind != CanonKind.String ||
            !fields.TryGetValue("stream_id", out var streamValue) ||
            streamValue.Kind != CanonKind.String)
        {
            return null;
        }

        var operation = operationValue.StringValue;
        var callerId = callerValue.StringValue;
        var streamId = streamValue.StringValue;
        if (!string.Equals(operation, "anchor", StringComparison.Ordinal) &&
            !string.Equals(operation, "checkpoint", StringComparison.Ordinal))
        {
            return null;
        }

        if (!BrokerService.IsValidToken(callerId) ||
            !string.Equals(callerId, peerCommonName, StringComparison.Ordinal))
        {
            return null;
        }

        if (!BrokerService.IsValidToken(streamId))
        {
            return null;
        }

        if (string.Equals(operation, "anchor", StringComparison.Ordinal))
        {
            if (!BrokerService.HasExactKeys(
                    request,
                    "schema",
                    "operation",
                    "caller_id",
                    "stream_id",
                    "sequence",
                    "digest"))
            {
                return null;
            }

            if (!fields.TryGetValue("sequence", out var sequenceValue) ||
                !ProductionValues.TryStrictIntFromValue(sequenceValue, out var sequence))
            {
                return null;
            }

            if (!fields.TryGetValue("digest", out var digestValue) ||
                digestValue.Kind != CanonKind.String)
            {
                return null;
            }

            var digest = digestValue.StringValue;
            if (sequence < 1 || !BrokerService.IsHex64(digest))
            {
                return null;
            }

            return new DecodedWitnessRequest
            {
                Schema = WitnessClient.WitnessRpcSchema,
                Operation = operation,
                CallerId = callerId,
                StreamId = streamId,
                Sequence = sequence,
                Digest = digest,
            };
        }

        if (!BrokerService.HasExactKeys(request, "schema", "operation", "caller_id", "stream_id"))
        {
            return null;
        }

        return new DecodedWitnessRequest
        {
            Schema = WitnessClient.WitnessRpcSchema,
            Operation = operation,
            CallerId = callerId,
            StreamId = streamId,
            Sequence = 0,
            Digest = string.Empty,
        };
    }

    /// <summary>Begins listening on the configured address.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_listener is not null || _acceptThread is not null)
            {
                throw new WitnessServiceException("witness TLS server already started");
            }

            TcpListener listener;
            try
            {
                IPAddress address;
                if (!IPAddress.TryParse(_host, out var parsed))
                {
                    var addresses = Dns.GetHostAddresses(_host);
                    if (addresses.Length == 0)
                    {
                        throw new WitnessServiceException("witness TLS listener failed");
                    }

                    address = addresses[0];
                }
                else
                {
                    address = parsed;
                }

                listener = new TcpListener(address, _port);
                listener.Start();
            }
            catch (WitnessServiceException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new WitnessServiceException("witness TLS listener failed");
            }

            int actualPort;
            try
            {
                actualPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            }
            catch (Exception)
            {
                try
                {
                    listener.Stop();
                }
                catch (Exception)
                {
                }

                throw new WitnessServiceException("witness TLS listener failed");
            }

            _stopping = false;
            _slots = 0;
            _connections.Clear();
            _actualPort = actualPort;
            var thread = new Thread(() => AcceptLoop(listener))
            {
                IsBackground = true,
                Name = "witness-tls-accept",
            };
            _listener = listener;
            _acceptThread = thread;
            thread.Start();
        }
    }

    /// <summary>Closes the listener and active connections; idempotent.</summary>
    public void Stop()
    {
        TcpListener? listener;
        Thread? acceptThread;
        lock (_gate)
        {
            _stopping = true;
            listener = _listener;
            acceptThread = _acceptThread;
            _listener = null;
            _acceptThread = null;
        }

        if (listener is not null)
        {
            try
            {
                listener.Stop();
            }
            catch (Exception)
            {
            }
        }

        if (acceptThread is not null && acceptThread != Thread.CurrentThread)
        {
            try
            {
                acceptThread.Join();
            }
            catch (Exception)
            {
            }
        }

        lock (_gate)
        {
            foreach (var connection in _connections)
            {
                try
                {
                    connection.Client.Shutdown(SocketShutdown.Both);
                }
                catch (Exception)
                {
                }
            }
        }

        var waitDeadline = DateTime.UtcNow
            + TimeSpan.FromSeconds(_requestTimeout)
            + TimeSpan.FromSeconds(1.0);
        lock (_gate)
        {
            while (_activeWorkers > 0)
            {
                var remaining = waitDeadline - DateTime.UtcNow;
                if (remaining <= TimeSpan.Zero)
                {
                    break;
                }

                Monitor.Wait(_gate, Math.Max(1, (int)Math.Ceiling(remaining.TotalMilliseconds)));
            }

            _slots = 0;
            _connections.Clear();
            _actualPort = -1;
        }
    }

    /// <summary>Stops the listener and releases the loaded certificate material.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        Stop();
        TlsMaterial.Release(_serverCertificate);
        _serverCertificate.Dispose();
    }

    private void AcceptLoop(TcpListener listener)
    {
        while (true)
        {
            TcpClient client;
            try
            {
                client = listener.AcceptTcpClient();
            }
            catch (Exception)
            {
                lock (_gate)
                {
                    if (_stopping)
                    {
                        return;
                    }
                }

                Thread.Sleep(10);
                continue;
            }

            long id;
            lock (_gate)
            {
                if (_stopping || _slots >= _maxConnections)
                {
                    try
                    {
                        client.Client.Shutdown(SocketShutdown.Both);
                    }
                    catch (Exception)
                    {
                    }

                    try
                    {
                        client.Dispose();
                    }
                    catch (Exception)
                    {
                    }

                    continue;
                }

                id = _nextId;
                _nextId = unchecked(_nextId + 1);
                _slots++;
                _activeWorkers++;
                _connections.Add(client);
            }

            var worker = new Thread(() => Worker(client, id))
            {
                IsBackground = true,
                Name = $"witness-tls-conn-{id}",
            };
            try
            {
                worker.Start();
            }
            catch (Exception)
            {
                lock (_gate)
                {
                    _connections.Remove(client);
                    if (_slots > 0)
                    {
                        _slots--;
                    }

                    if (_activeWorkers > 0)
                    {
                        _activeWorkers--;
                    }

                    Monitor.PulseAll(_gate);
                }

                try
                {
                    client.Client.Shutdown(SocketShutdown.Both);
                }
                catch (Exception)
                {
                }

                try
                {
                    client.Dispose();
                }
                catch (Exception)
                {
                }
            }
        }
    }

    private void Worker(TcpClient client, long id)
    {
        var completed = false;
        try
        {
            completed = HandleConnection(client);
        }
        catch (Exception)
        {
        }
        finally
        {
            if (!completed)
            {
                try
                {
                    client.Client.LingerState = new LingerOption(true, 0);
                }
                catch (Exception)
                {
                }
            }

            lock (_gate)
            {
                _connections.Remove(client);
                if (_slots > 0)
                {
                    _slots--;
                }

                if (_activeWorkers > 0)
                {
                    _activeWorkers--;
                }

                Monitor.PulseAll(_gate);
            }

            try
            {
                // Close only after the slot is released, mirroring the Rust
                // worker that drops its stream after decrementing the slot so
                // a peer observing the close sees a freed slot.
                if (!completed)
                {
                    client.Client.Close(0);
                }
            }
            catch (Exception)
            {
            }

            try
            {
                client.Dispose();
            }
            catch (Exception)
            {
            }
        }
    }

    private bool HandleConnection(TcpClient tcp)
    {
        var deadline = TlsDeadline.After(_requestTimeout);
        var network = new DeadlineStream(tcp.GetStream(), deadline);
        using var ssl = new SslStream(network, leaveInnerStreamOpen: true);
        var options = new SslServerAuthenticationOptions
        {
            ServerCertificateContext = _serverCertificateContext,
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            AllowTlsResume = false,
            AllowRenegotiation = false,
            RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                TlsMaterial.Validate(
                    certificate as X509Certificate2,
                    _clientRoots,
                    clientAuth: true,
                    errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)),
        };
        try
        {
            ssl.AuthenticateAsServer(options);
        }
        catch (Exception)
        {
            return Reject(tcp);
        }

        var peerCertificate = ssl.RemoteCertificate as X509Certificate2;
        if (peerCertificate is null || deadline.Expired)
        {
            return Reject(tcp);
        }

        try
        {
            var remaining = deadline.Remaining();
            if (remaining <= TimeSpan.Zero)
            {
                return Reject(tcp);
            }

            _revocation.CheckPeerCertificate(peerCertificate.RawData, remaining);
        }
        catch (Exception)
        {
            return Reject(tcp);
        }

        var peerCommonName = TlsChannel.CommonNameFromDer(peerCertificate.RawData);
        if (peerCommonName is null)
        {
            return Reject(tcp);
        }

        if (!_allowedCallers.Contains(peerCommonName))
        {
            return Reject(tcp);
        }

        var data = ReadRequest(ssl, deadline);
        if (data is null)
        {
            return Reject(tcp);
        }

        var request = DecodeWitnessRequest(data, peerCommonName);
        if (request is null)
        {
            return Reject(tcp);
        }

        if (!_streamGrants.TryGetValue(request.CallerId, out var granted) ||
            !granted.Contains(request.StreamId))
        {
            SendResponse(ssl, ErrorResponse(), deadline);
            return true;
        }

        CanonValue response;
        try
        {
            CanonValue receipt;
            lock (_witnessLock)
            {
                if (string.Equals(request.Operation, "anchor", StringComparison.Ordinal))
                {
                    receipt = _witness.Anchor(request.StreamId, request.Sequence, request.Digest);
                }
                else
                {
                    var head = _witness.Head(request.StreamId);
                    receipt = head is not null &&
                              head.Kind == CanonKind.Object &&
                              head.ObjectValue.TryGetValue("receipt", out var stored)
                        ? stored
                        : CanonValue.Null;
                }
            }

            response = CanonValue.Object(
                ("schema", CanonValue.String(WitnessClient.WitnessRpcSchema)),
                ("ok", CanonValue.Bool(true)),
                ("receipt", receipt));
        }
        catch (Exception)
        {
            response = ErrorResponse();
        }

        SendResponse(ssl, response, deadline);
        return true;
    }

    private byte[]? ReadRequest(SslStream ssl, TlsDeadline deadline)
    {
        var data = new List<byte>();
        var buffer = new byte[4_096];
        while (true)
        {
            if (deadline.Expired)
            {
                return null;
            }

            int count;
            try
            {
                count = ssl.Read(buffer, 0, buffer.Length);
            }
            catch (Exception)
            {
                return null;
            }

            if (count == 0)
            {
                return data.Count > _maxRequestBytes ? null : data.ToArray();
            }

            data.AddRange(buffer.AsSpan(0, count).ToArray());
            if (buffer.AsSpan(0, count).IndexOf((byte)0x0a) >= 0)
            {
                return data.Count > _maxRequestBytes ? null : data.ToArray();
            }

            if (data.Count > _maxRequestBytes)
            {
                return null;
            }
        }
    }

    private static byte[]? EncodeResponse(CanonValue response)
    {
        byte[] payload;
        try
        {
            payload = Canon.CanonicalBytes(response);
        }
        catch (Exception)
        {
            return null;
        }

        if (payload.Length + 1 > WitnessClient.MaxWitnessResponseBytes)
        {
            try
            {
                payload = Canon.CanonicalBytes(ErrorResponse());
            }
            catch (Exception)
            {
                return null;
            }
        }

        var data = new byte[payload.Length + 1];
        payload.CopyTo(data, 0);
        data[^1] = 0x0a;
        return data;
    }

    private static CanonValue ErrorResponse() => CanonValue.Object(
        ("schema", CanonValue.String(WitnessClient.WitnessRpcSchema)),
        ("ok", CanonValue.Bool(false)),
        ("error", CanonValue.String("witness refused request")));

    private static void SendResponse(SslStream ssl, CanonValue response, TlsDeadline deadline)
    {
        var data = EncodeResponse(response);
        if (data is null || deadline.Expired)
        {
            return;
        }

        if (!WriteAll(ssl, data, deadline))
        {
            return;
        }

        try
        {
            var remaining = deadline.RemainingMilliseconds();
            if (remaining > 0)
            {
                ssl.ShutdownAsync().Wait(remaining);
            }
        }
        catch (Exception)
        {
        }
    }

    private static bool WriteAll(SslStream ssl, byte[] data, TlsDeadline deadline)
    {
        try
        {
            if (deadline.Expired)
            {
                return false;
            }

            ssl.Write(data, 0, data.Length);
            ssl.Flush();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool Reject(TcpClient tcp)
    {
        try
        {
            tcp.Client.LingerState = new LingerOption(true, 0);
        }
        catch (Exception)
        {
        }

        return false;
    }

    private static string RequireExactString(string? value, string name)
    {
        if (string.IsNullOrEmpty(value) ||
            ProductionValues.CodePointCount(value) > 255 ||
            !string.Equals(value, value.Trim(), StringComparison.Ordinal) ||
            value.Any(character => character < 0x20 || character == 0x7f))
        {
            throw new WitnessServiceException(
                $"{name} must be a bounded string without control characters");
        }

        return value;
    }

    private static string RequireToken(string? value, string name)
    {
        if (!BrokerService.IsValidToken(value))
        {
            throw new WitnessServiceException($"{name} must be a bounded token");
        }

        return value!;
    }

    private static string RequirePath(string? path, string name)
    {
        WitnessServiceException Invalid() =>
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
        catch (WitnessServiceException)
        {
            throw;
        }
        catch (Exception)
        {
            throw Invalid();
        }

        return path;
    }

    private static string RequirePrivateKeyPath(string? path, string name)
    {
        var resolved = RequirePath(path, name);
        if (!PrivateKeyModeOk(resolved))
        {
            throw new WitnessServiceException($"{name} must be owner-only");
        }

        return resolved;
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

    private static int RequirePort(int value, string name)
    {
        if (value < 0 || value > 65_535)
        {
            throw new WitnessServiceException($"{name} is out of range");
        }

        return value;
    }

    private static double RequireTimeout(double value, string name)
    {
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
        {
            throw new WitnessServiceException($"{name} must be a positive finite number");
        }

        if (value > TlsDer.MaxTimeoutSeconds)
        {
            throw new WitnessServiceException($"{name} must not exceed 31536000 seconds");
        }

        return value;
    }

    private static int RequireIntBound(long value, string name, long lower, long upper)
    {
        if (value < lower || value > upper)
        {
            throw new WitnessServiceException($"{name} is out of range");
        }

        return (int)value;
    }
}
