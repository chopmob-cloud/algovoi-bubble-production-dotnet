using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Broker;

namespace AlgoVoi.BubbleProduction.Transport;

/// <summary>Broker error taxonomy matching the reference broker transport seam.</summary>
public enum BrokerTlsErrorKind
{
    /// <summary>Configuration or lifecycle failure.</summary>
    Base,

    /// <summary>Malformed broker response.</summary>
    Auth,

    /// <summary>Transport failure.</summary>
    Client,
}

/// <summary>Raised when broker TLS configuration, transport or decoding fails.</summary>
public sealed class BrokerTlsException : Exception
{
    /// <summary>Constructs a broker TLS refusal with a reference-taxonomy message.</summary>
    public BrokerTlsException(BrokerTlsErrorKind kind, string message) : base(message)
    {
        Kind = kind;
    }

    /// <summary>The error taxonomy kind.</summary>
    public BrokerTlsErrorKind Kind { get; }

    /// <summary>The refusal message.</summary>
    public override string Message => base.Message;
}

/// <summary>Request handler seam used by the broker TLS listener.</summary>
public interface IBrokerTlsRequestHandler
{
    /// <summary>
    /// Handles one decoded request object and returns the response object.
    /// Throwing (or returning a non-object value) closes the connection without
    /// a response, matching the reference fail-closed server.
    /// </summary>
    CanonValue HandleRequest(CanonValue request);
}

/// <summary>Reference constants for the broker TLS transport.</summary>
public static class BrokerTls
{
    /// <summary>Maximum broker TLS request bytes.</summary>
    public const int MaxRequestBytes = 65_536;

    /// <summary>Maximum broker TLS response bytes.</summary>
    public const int MaxResponseBytes = 131_072;

    /// <summary>Default exchange and request timeout seconds.</summary>
    public const double DefaultTimeoutSeconds = 5.0;

    /// <summary>Default maximum concurrent connections.</summary>
    public const long DefaultMaxConnections = 16;

    /// <summary>Upper bound for maximum concurrent connections.</summary>
    public const long MaxConnectionsUpper = 128;
}

/// <summary>Configures <see cref="BrokerTlsClientTransport"/>.</summary>
public sealed class BrokerTlsClientOptions
{
    /// <summary>Expected server name; defaults to the host.</summary>
    public string? ServerName { get; set; }

    /// <summary>Trusted CA certificate PEM file.</summary>
    public string CaFile { get; set; } = string.Empty;

    /// <summary>Client certificate chain PEM file.</summary>
    public string CertFile { get; set; } = string.Empty;

    /// <summary>Client private key PEM file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Exchange timeout seconds; defaults to <c>5.0</c>.</summary>
    public double? Timeout { get; set; }

    /// <summary>
    /// Explicit revocation checker; defaults to the policy derived from
    /// <see cref="CaFile"/> (<c>&lt;ca_file&gt;.crl</c>).
    /// </summary>
    public ITlsRevocationChecker? Revocation { get; set; }
}

/// <summary>Configures <see cref="BrokerTlsServer"/>.</summary>
public sealed class BrokerTlsServerOptions
{
    /// <summary>Server certificate chain PEM file.</summary>
    public string CertFile { get; set; } = string.Empty;

    /// <summary>Server private key PEM file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Trusted client CA certificate PEM file.</summary>
    public string ClientCaFile { get; set; } = string.Empty;

    /// <summary>Maximum request bytes; defaults to 65536.</summary>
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
}

/// <summary>Length-bounded newline-framed broker client over TLS 1.3 mutual auth.</summary>
public sealed class BrokerTlsClientTransport : IBrokerTransport
{
    private readonly string _host;
    private readonly int _port;
    private readonly string _serverName;
    private readonly string _caFile;
    private readonly string _certFile;
    private readonly string _keyFile;
    private readonly double _timeout;
    private readonly ITlsRevocationChecker _revocation;

    /// <summary>Validates configuration and TLS material.</summary>
    public BrokerTlsClientTransport(string host, int port, BrokerTlsClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var hostValue = BrokerTlsValidation.RequireExactString(host, "host");
        var portValue = BrokerTlsValidation.RequirePort(port, "port", allowZero: false);
        var serverName = options.ServerName is null
            ? hostValue
            : BrokerTlsValidation.RequireExactString(options.ServerName, "server_name");
        var caFile = BrokerTlsValidation.RequirePath(options.CaFile, "ca_file");
        var certFile = BrokerTlsValidation.RequirePath(options.CertFile, "certfile");
        var keyFile = BrokerTlsValidation.RequirePrivateKeyPath(options.KeyFile, "keyfile");
        var timeout = BrokerTlsValidation.RequireTimeout(options.Timeout ?? BrokerTls.DefaultTimeoutSeconds, "timeout");
        try
        {
            var material = TlsMaterial.LoadClientMaterial(caFile, certFile, keyFile);
            material.Release();
        }
        catch (TlsChannelException)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Base, "TLS client configuration failed");
        }

        ITlsRevocationChecker revocation;
        if (options.Revocation is not null)
        {
            revocation = options.Revocation;
        }
        else
        {
            try
            {
                revocation = TlsRevocation.ForCaFile(caFile);
            }
            catch (TlsRevocationException)
            {
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "TLS client revocation configuration failed");
            }
            catch (Exception)
            {
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "TLS client revocation configuration failed");
            }
        }

        _host = hostValue;
        _port = portValue;
        _serverName = serverName;
        _caFile = caFile;
        _certFile = certFile;
        _keyFile = keyFile;
        _timeout = timeout;
        _revocation = revocation;
    }

    /// <summary>Sends a canonical broker request and returns the decoded response.</summary>
    public CanonValue Exchange(CanonValue request)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] payload;
        try
        {
            payload = Canon.CanonicalBytes(request);
        }
        catch (CanonException)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Client, "broker TLS transport failed");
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
            MaxResponseBytes = BrokerTls.MaxResponseBytes,
            StopAtNewline = true,
        };
        byte[] raw;
        try
        {
            raw = TlsChannel.Exchange(config, data, _revocation);
        }
        catch (Exception)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Client, "broker TLS transport failed");
        }

        return DecodeResponse(raw);
    }

    private static CanonValue DecodeResponse(byte[] raw)
    {
        if (raw.Length > BrokerTls.MaxResponseBytes)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Auth, "broker response is too large");
        }

        var newline = Array.IndexOf(raw, (byte)0x0a);
        var line = newline >= 0 ? raw.AsSpan(0, newline) : raw.AsSpan();
        if (line.Length == 0)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Auth, "broker returned no response");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(line);
        }
        catch (DecoderFallbackException)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Auth, "broker response is not JSON");
        }

        CanonValue probe;
        try
        {
            probe = Canon.Loads(text);
        }
        catch (CanonException ex) when (ex.Message == "top level JSON value must be an object")
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Auth, "broker response is not an object");
        }
        catch (Exception)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Auth, "broker response is not JSON");
        }

        if (probe.Kind != CanonKind.Object)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Auth, "broker response is not an object");
        }

        return probe;
    }
}

/// <summary>TLS 1.3 mutual-auth broker listener.</summary>
public sealed class BrokerTlsServer : IDisposable
{
    private readonly IBrokerTlsRequestHandler _handler;
    private readonly string _host;
    private readonly int _port;
    private readonly int _maxRequestBytes;
    private readonly double _requestTimeout;
    private readonly int _maxConnections;
    private readonly ITlsRevocationChecker _revocation;
    private readonly X509Certificate2Collection _clientRoots;
    private readonly X509Certificate2 _serverCertificate;
    private readonly SslStreamCertificateContext _serverCertificateContext;
    private readonly object _gate = new();
    private readonly object _engineLock = new();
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
    public BrokerTlsServer(IBrokerTlsRequestHandler handler, string host, int port, BrokerTlsServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(options);
        _handler = handler;
        _host = BrokerTlsValidation.RequireExactString(host, "host");
        _port = BrokerTlsValidation.RequirePort(port, "port", allowZero: true);
        var certFile = BrokerTlsValidation.RequirePath(options.CertFile, "certfile");
        var keyFile = BrokerTlsValidation.RequirePrivateKeyPath(options.KeyFile, "keyfile");
        var clientCaFile = BrokerTlsValidation.RequirePath(options.ClientCaFile, "client_ca_file");
        _maxRequestBytes = BrokerTlsValidation.RequireIntBound(
            options.MaxRequestBytes ?? BrokerTls.MaxRequestBytes,
            "max_request_bytes",
            1,
            BrokerTls.MaxRequestBytes);
        _requestTimeout = BrokerTlsValidation.RequireTimeout(
            options.RequestTimeout ?? BrokerTls.DefaultTimeoutSeconds,
            "request_timeout");
        _maxConnections = BrokerTlsValidation.RequireIntBound(
            options.MaxConnections ?? BrokerTls.DefaultMaxConnections,
            "max_connections",
            1,
            BrokerTls.MaxConnectionsUpper);

        X509Certificate2 serverCertificate;
        X509Certificate2Collection clientRoots;
        try
        {
            var certPem = File.ReadAllBytes(certFile);
            var keyPem = File.ReadAllBytes(keyFile);
            var clientCaPem = File.ReadAllBytes(clientCaFile);
            clientRoots = TlsMaterial.LoadRoots(clientCaPem);
            serverCertificate = TlsMaterial.LoadServerCertificate(certPem, keyPem);
            _serverCertificateContext = SslStreamCertificateContext.Create(serverCertificate, null, offline: true);
        }
        catch (Exception)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Base, "TLS server configuration failed");
        }

        ITlsRevocationChecker revocation;
        if (options.Revocation is not null)
        {
            revocation = options.Revocation;
        }
        else
        {
            try
            {
                revocation = TlsRevocation.ForCaFile(clientCaFile);
            }
            catch (Exception)
            {
                TlsMaterial.Release(serverCertificate);
                serverCertificate.Dispose();
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "TLS server revocation configuration failed");
            }
        }

        _serverCertificate = serverCertificate;
        _clientRoots = clientRoots;
        _revocation = revocation;
    }

    /// <summary>Returns the bound port, or an error when the server is not started.</summary>
    public int Port
    {
        get
        {
            lock (_gate)
            {
                if (_actualPort < 0)
                {
                    throw new BrokerTlsException(BrokerTlsErrorKind.Base, "broker TLS server is not started");
                }

                return _actualPort;
            }
        }
    }

    /// <summary>Begins listening on the configured address.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "broker TLS server is not started");
            }

            if (_listener is not null || _acceptThread is not null)
            {
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "broker TLS server already started");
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
                        throw new BrokerTlsException(BrokerTlsErrorKind.Base, "broker TLS listener failed");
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
            catch (BrokerTlsException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "broker TLS listener failed");
            }

            int actualPort;
            try
            {
                actualPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            }
            catch (Exception)
            {
                listener.Stop();
                throw new BrokerTlsException(BrokerTlsErrorKind.Base, "broker TLS listener failed");
            }

            _stopping = false;
            _slots = 0;
            _connections.Clear();
            _actualPort = actualPort;
            var thread = new Thread(() => AcceptLoop(listener))
            {
                IsBackground = true,
                Name = "broker-tls-accept",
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

        if (acceptThread is not null)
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

        var waitDeadline = DateTime.UtcNow + TimeSpan.FromSeconds(_requestTimeout) + TimeSpan.FromSeconds(1.0);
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

                    client.Dispose();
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
                Name = $"broker-tls-conn-{id}",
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
                    client.Client.LingerState = new LingerOption(true, 0);
                }
                catch (Exception)
                {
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
                // Reference behaviour: a rejected or failed connection is torn
                // down without a clean TLS close-notify, which the peer sees
                // as a transport failure.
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
        using var ssl = new SslStream(network, leaveInnerStreamOpen: false);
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
            _revocation.CheckPeerCertificate(peerCertificate.RawData, deadline.Remaining());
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

        var data = ReadRequest(ssl, deadline);
        if (data is null)
        {
            return Reject(tcp);
        }

        var newline = Array.IndexOf(data, (byte)0x0a);
        var line = newline >= 0 ? data.AsSpan(0, newline) : data.AsSpan();
        if (line.Length == 0)
        {
            return Reject(tcp);
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(line);
        }
        catch (DecoderFallbackException)
        {
            return Reject(tcp);
        }

        CanonValue request;
        try
        {
            request = Canon.Loads(text);
        }
        catch (Exception)
        {
            return Reject(tcp);
        }

        if (request.Kind != CanonKind.Object || !RequestCallerMatches(request, peerCommonName))
        {
            return Reject(tcp);
        }

        CanonValue response;
        lock (_engineLock)
        {
            try
            {
                response = _handler.HandleRequest(request);
            }
            catch (Exception)
            {
                return Reject(tcp);
            }
        }

        if (response is null || response.Kind != CanonKind.Object)
        {
            return Reject(tcp);
        }

        byte[] payload;
        try
        {
            payload = Canon.CanonicalBytes(response);
        }
        catch (Exception)
        {
            return Reject(tcp);
        }

        var output = new byte[payload.Length + 1];
        payload.CopyTo(output, 0);
        output[^1] = 0x0a;
        if (deadline.Expired)
        {
            return Reject(tcp);
        }

        if (!WriteAll(ssl, output, deadline))
        {
            return Reject(tcp);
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

        return true;
    }


    private static bool Reject(TcpClient tcp)
    {
        try
        {
            tcp.Client.LingerState = new LingerOption(true, 0);
            tcp.Client.Close(0);
        }
        catch (Exception)
        {
        }

        return false;
    }

    private byte[]? ReadRequest(SslStream ssl, TlsDeadline deadline)
    {
        var data = new List<byte>();
        var buffer = new byte[4096];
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

    private static bool RequestCallerMatches(CanonValue request, string peerCommonName)
    {
        if (!request.ObjectValue.TryGetValue("payload", out var payload)
            || payload.Kind != CanonKind.Object)
        {
            return false;
        }

        if (!payload.ObjectValue.TryGetValue("caller_id", out var callerId)
            || callerId.Kind != CanonKind.String)
        {
            return false;
        }

        var value = callerId.StringValue;
        return value.Length > 0 && string.Equals(value, peerCommonName, StringComparison.Ordinal);
    }
}

/// <summary>Shared configuration validation for the broker TLS transport.</summary>
internal static class BrokerTlsValidation
{
    public static string RequireExactString(string? value, string name)
    {
        if (string.IsNullOrEmpty(value)
            || value.Length > 255
            || value != value.Trim()
            || value.Any(character => character < 0x20 || character == 0x7f))
        {
            throw new BrokerTlsException(
                BrokerTlsErrorKind.Base,
                $"{name} must be a bounded string without control characters");
        }

        return value;
    }

    public static int RequirePort(int value, string name, bool allowZero)
    {
        var lower = allowZero ? 0 : 1;
        if (value < lower || value > 65535)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Base, $"{name} is out of range");
        }

        return value;
    }

    public static string RequirePath(string? path, string name)
    {
        BrokerTlsException Invalid() =>
            new(BrokerTlsErrorKind.Base, $"{name} must name an existing file");
        if (string.IsNullOrEmpty(path))
        {
            throw Invalid();
        }

        try
        {
            var attributes = File.GetAttributes(path);
            if (attributes.HasFlag(FileAttributes.Directory) || attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw Invalid();
            }
        }
        catch (BrokerTlsException)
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
            throw new BrokerTlsException(BrokerTlsErrorKind.Base, $"{name} must be owner-only");
        }

        return resolved;
    }

    public static double RequireTimeout(double value, string name)
    {
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
        {
            throw new BrokerTlsException(
                BrokerTlsErrorKind.Base,
                $"{name} must be a positive finite number");
        }

        if (value > TlsDer.MaxTimeoutSeconds)
        {
            throw new BrokerTlsException(
                BrokerTlsErrorKind.Base,
                $"{name} must not exceed 31536000 seconds");
        }

        return value;
    }

    public static int RequireIntBound(long value, string name, long lower, long upper)
    {
        if (value < lower || value > upper)
        {
            throw new BrokerTlsException(BrokerTlsErrorKind.Base, $"{name} is out of range");
        }

        return (int)value;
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
