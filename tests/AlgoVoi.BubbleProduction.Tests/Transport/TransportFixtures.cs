using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Transport;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Transport;

internal static class TransportFixtures
{
    public static string FixturePath(string name) => Fixtures.FixtureDir("tls", name);

    public static byte[] FixtureBytes(string name) => File.ReadAllBytes(FixturePath(name));

    public static long ManifestEpoch()
    {
        using var stream = File.OpenRead(FixturePath("manifest.json"));
        using var document = System.Text.Json.JsonDocument.Parse(stream);
        return document.RootElement.GetProperty("generated_at_epoch").GetInt64();
    }

    public static string ManifestOcspRequestHex()
    {
        using var stream = File.OpenRead(FixturePath("manifest.json"));
        using var document = System.Text.Json.JsonDocument.Parse(stream);
        return document.RootElement.GetProperty("ocsp_request_der_hex").GetString()!;
    }

    public static Func<DateTimeOffset?> FixedClock()
    {
        var epoch = ManifestEpoch();
        return () => DateTimeOffset.FromUnixTimeSeconds(epoch);
    }

    public static Func<DateTimeOffset?> ClockAt(long seconds) =>
        () => DateTimeOffset.FromUnixTimeSeconds(seconds);

    public static TlsRevocationPolicyInit BaseInit(string crlName) => new()
    {
        CrlFile = FixturePath(crlName),
        IssuerCertFile = FixturePath("ca.pem"),
        OcspUrl = null,
        OcspTimeout = null,
        MaxOcspResponseBytes = null,
        Clock = FixedClock(),
    };

    public static TlsRevocationPolicy MakePolicy(string crlName) =>
        new(BaseInit(crlName));

    public static TlsRevocationPolicy PolicyWith(string crlName, Action<TlsRevocationPolicyInit> mutate)
    {
        var init = BaseInit(crlName);
        mutate(init);
        return new TlsRevocationPolicy(init);
    }

    public static ITlsRevocationChecker Checker(string crlName) => MakePolicy(crlName);

    public static TlsClientChannelConfig ChannelConfig(
        int port,
        string keyFile,
        double timeout = 5.0,
        int maxResponseBytes = 1024,
        bool stopAtNewline = true) => new()
    {
        Host = "127.0.0.1",
        Port = port,
        ServerName = "127.0.0.1",
        CaFile = FixturePath("ca.pem"),
        CertFile = FixturePath("client.pem"),
        KeyFile = keyFile,
        Timeout = timeout,
        MaxResponseBytes = maxResponseBytes,
        StopAtNewline = stopAtNewline,
    };

    public static CanonValue BrokerRequest(string caller, string body) => CanonValue.Object(
        ("protocol", CanonValue.String("bubble-broker-v1")),
        ("payload", CanonValue.Object(
            ("caller_id", CanonValue.String(caller)),
            ("operation", CanonValue.String("sign")),
            ("key_id", CanonValue.String("k1")),
            ("body", CanonValue.Object(
                ("message_hex", CanonValue.String(Bytes.BytesToHex(Encoding.UTF8.GetBytes(body)))))))));

    public static byte[] CanonicalRequest(string caller, string body) =>
        Canon.CanonicalBytes(BrokerRequest(caller, body));

    public static string Env(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} missing");
}

/// <summary>Stages a copy of the fixture private keys into a temp directory.</summary>
internal sealed class KeyDirectory : IDisposable
{
    private readonly Fixtures.TempDirectory _dir = new();

    public KeyDirectory()
    {
        foreach (var source in Directory.EnumerateFiles(Fixtures.FixtureDir("tls")))
        {
            if (System.IO.Path.GetExtension(source) != ".key")
            {
                continue;
            }

            File.Copy(source, System.IO.Path.Combine(_dir.Path, System.IO.Path.GetFileName(source)), overwrite: true);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    System.IO.Path.Combine(_dir.Path, System.IO.Path.GetFileName(source)),
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
    }

    public string KeyPath(string name) => _dir.Join(name);

    public void Dispose() => _dir.Dispose();
}

/// <summary>Records handler calls and returns a fixed broker response.</summary>
internal sealed class TestBrokerHandler : IBrokerTlsRequestHandler
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);

    public CanonValue HandleRequest(CanonValue request)
    {
        Interlocked.Increment(ref _calls);
        return CanonValue.Object(
            ("ok", CanonValue.Bool(true)),
            ("error", CanonValue.String(string.Empty)),
            ("payload", CanonValue.Object(("ok", CanonValue.Bool(true)))));
    }
}

/// <summary>Minimal single-threaded HTTP server on loopback for OCSP tests.</summary>
internal sealed class LoopbackHttpServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly Func<byte[], byte[]> _handler;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    public LoopbackHttpServer(Func<byte[], byte[]> handler)
    {
        _handler = handler;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Address = (IPEndPoint)_listener.LocalEndpoint;
        _loop = Task.Run(AcceptLoop);
    }

    public IPEndPoint Address { get; }

    public string Url => $"http://{Address}/ocsp";

    public string AddressString => Address.ToString();

    public static byte[] HttpBody(int status, byte[] body)
    {
        var reason = status switch
        {
            200 => "OK",
            500 => "Internal Server Error",
            _ => "Status",
        };
        var head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {reason}\r\n"
            + "Content-Type: application/ocsp-response\r\n"
            + $"Content-Length: {body.Length}\r\n"
            + "Connection: close\r\n\r\n");
        return TlsDer.Concat(head, body);
    }

    private async Task AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception)
            {
                if (_stop.IsCancellationRequested)
                {
                    return;
                }

                continue;
            }

            try
            {
                using (client)
                using (var stream = client.GetStream())
                {
                    stream.ReadTimeout = 2000;
                    var request = new List<byte>();
                    var buffer = new byte[4096];
                    while (true)
                    {
                        int count;
                        try
                        {
                            count = stream.Read(buffer, 0, buffer.Length);
                        }
                        catch (Exception)
                        {
                            break;
                        }

                        if (count == 0)
                        {
                            break;
                        }

                        request.AddRange(buffer.AsSpan(0, count).ToArray());
                        var bytes = request.ToArray();
                        var headerEnd = TlsDer.FindSubslice(bytes, Encoding.ASCII.GetBytes("\r\n\r\n"), 0);
                        if (headerEnd >= 0)
                        {
                            var head = Encoding.ASCII.GetString(bytes, 0, headerEnd);
                            var contentLength = 0;
                            foreach (var line in head.Split("\r\n"))
                            {
                                var colon = line.IndexOf(':');
                                if (colon < 0)
                                {
                                    continue;
                                }

                                if (string.Equals(line[..colon].Trim(), "content-length", StringComparison.OrdinalIgnoreCase)
                                    && int.TryParse(line[(colon + 1)..].Trim(), out var parsed))
                                {
                                    contentLength = parsed;
                                }
                            }

                            if (bytes.Length >= headerEnd + 4 + contentLength)
                            {
                                break;
                            }
                        }
                    }

                    var response = _handler(request.ToArray());
                    try
                    {
                        stream.Write(response, 0, response.Length);
                        stream.Flush();
                    }
                    catch (Exception)
                    {
                    }
                }
            }
            catch (Exception)
            {
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _listener.Stop();
        }
        catch (Exception)
        {
        }

        try
        {
            _loop.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
        }

        _stop.Dispose();
    }
}

/// <summary>Loopback TCP listener that accepts connections and never replies.</summary>
internal sealed class StalledTcpServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<TcpClient> _accepted = new();
    private readonly Task _loop;

    public StalledTcpServer()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Address = (IPEndPoint)_listener.LocalEndpoint;
        _loop = Task.Run(AcceptLoop);
    }

    public IPEndPoint Address { get; }

    public string Url(string scheme) => $"{scheme}://{Address}/ocsp";

    private async Task AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                lock (_accepted)
                {
                    _accepted.Add(client);
                }
            }
            catch (Exception)
            {
                if (_stop.IsCancellationRequested)
                {
                    return;
                }
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _listener.Stop();
        }
        catch (Exception)
        {
        }

        lock (_accepted)
        {
            foreach (var client in _accepted)
            {
                try
                {
                    client.Dispose();
                }
                catch (Exception)
                {
                }
            }
        }

        try
        {
            _loop.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
        }

        _stop.Dispose();
    }
}

/// <summary>Loopback TCP listener that writes one byte every 50 ms after accepting.</summary>
internal sealed class TrickleTcpServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    public TrickleTcpServer()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Address = (IPEndPoint)_listener.LocalEndpoint;
        _loop = Task.Run(Loop);
    }

    public IPEndPoint Address { get; }

    private async Task Loop()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception)
            {
                if (_stop.IsCancellationRequested)
                {
                    return;
                }

                continue;
            }

            using (client)
            {
                try
                {
                    var stream = client.GetStream();
                    // A structural TLS handshake record header (type handshake,
                    // legacy version 1.2, 16384-byte payload) keeps the platform
                    // TLS stack waiting for payload bytes while they trickle.
                    stream.Write([0x16, 0x03, 0x03, 0x40, 0x00], 0, 5);
                    stream.Flush();
                    while (!_stop.IsCancellationRequested)
                    {
                        stream.Write([0x16], 0, 1);
                        stream.Flush();
                        await Task.Delay(50, _stop.Token);
                    }
                }
                catch (Exception)
                {
                }
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _listener.Stop();
        }
        catch (Exception)
        {
        }

        try
        {
            _loop.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
        }

        _stop.Dispose();
    }
}

/// <summary>Raw loopback TLS server used for handshake and response-shape negatives.</summary>
internal sealed class RawTlsPeer : IDisposable
{
    public enum Mode
    {
        Responding,
        Silent,
        Trickle,
    }

    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    private readonly Mode _mode;
    private readonly byte[] _response;
    private readonly X509Certificate2 _serverCertificate;
    private readonly bool _requireClient;
    private bool? _handshakeResult;

    public RawTlsPeer(
        Mode mode,
        byte[]? response = null,
        bool tls12 = false,
        bool requireClient = true,
        bool recordHandshake = false)
    {
        _mode = mode;
        _response = response ?? [];
        _requireClient = requireClient;
        RecordHandshake = recordHandshake;
        var certPem = TransportFixtures.FixtureBytes("server.pem");
        var keyPem = TransportFixtures.FixtureBytes("server.key");
        _serverCertificate = TlsMaterialAccess.LoadServerCertificate(certPem, keyPem);
        Versions = tls12 ? SslProtocols.Tls12 : SslProtocols.Tls13;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(Loop);
    }

    public int Port { get; }

    public SslProtocols Versions { get; }

    public bool RecordHandshake { get; }

    public bool? WaitHandshakeResult(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            lock (_stop)
            {
                if (_handshakeResult is { } result)
                {
                    return result;
                }
            }

            Thread.Sleep(20);
        }

        return null;
    }

    private async Task Loop()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception)
            {
                if (_stop.IsCancellationRequested)
                {
                    return;
                }

                continue;
            }

            _ = Task.Run(() => Handle(client));
        }
    }

    private void Handle(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;
                using var ssl = new SslStream(stream, false);
                var options = new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(_serverCertificate, null, offline: true),
                    ClientCertificateRequired = _requireClient,
                    EnabledSslProtocols = Versions,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowTlsResume = false,
                    RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                        !_requireClient || (certificate is not null),
                };
                var handshakeOk = false;
                try
                {
                    ssl.AuthenticateAsServer(options);
                    handshakeOk = true;
                }
                catch (Exception)
                {
                }

                if (RecordHandshake)
                {
                    lock (_stop)
                    {
                        _handshakeResult = handshakeOk;
                    }
                }

                if (!handshakeOk)
                {
                    return;
                }

                switch (_mode)
                {
                    case Mode.Responding:
                    {
                        stream.ReadTimeout = 3000;
                        var buffer = new byte[4096];
                        var data = new List<byte>();
                        while (true)
                        {
                            int count;
                            try
                            {
                                count = ssl.Read(buffer, 0, buffer.Length);
                            }
                            catch (Exception)
                            {
                                break;
                            }

                            if (count == 0)
                            {
                                break;
                            }

                            data.AddRange(buffer.AsSpan(0, count).ToArray());
                            if (data.Contains((byte)0x0a))
                            {
                                break;
                            }
                        }

                        if (_response.Length > 0)
                        {
                            ssl.Write(_response, 0, _response.Length);
                            ssl.Flush();
                        }

                        try
                        {
                            ssl.ShutdownAsync().Wait(1000);
                        }
                        catch (Exception)
                        {
                        }

                        break;
                    }

                    case Mode.Silent:
                    {
                        stream.ReadTimeout = 10000;
                        var buffer = new byte[1024];
                        while (true)
                        {
                            int count;
                            try
                            {
                                count = ssl.Read(buffer, 0, buffer.Length);
                            }
                            catch (Exception)
                            {
                                break;
                            }

                            if (count == 0)
                            {
                                break;
                            }
                        }

                        break;
                    }

                    case Mode.Trickle:
                    {
                        for (var index = 0; index < 30 && !_stop.IsCancellationRequested; index++)
                        {
                            Thread.Sleep(50);
                            try
                            {
                                ssl.Write("x"u8);
                                ssl.Flush();
                            }
                            catch (Exception)
                            {
                                break;
                            }
                        }

                        break;
                    }
                }
            }
            catch (Exception)
            {
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _listener.Stop();
        }
        catch (Exception)
        {
        }

        try
        {
            _loop.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
        }

        _stop.Dispose();
        TlsMaterialAccess.Release(_serverCertificate);
        _serverCertificate.Dispose();
    }
}

/// <summary>Exposes the internal material helpers to tests through the InternalsVisibleTo grant.</summary>
internal static class TlsMaterialAccess
{
    public static X509Certificate2 LoadServerCertificate(byte[] certPem, byte[] keyPem) =>
        TlsMaterial.LoadServerCertificate(certPem, keyPem);

    public static X509Certificate2 LoadClientCertificate(byte[] certPem, byte[] keyPem) =>
        TlsMaterial.LoadClientCertificate(certPem, keyPem);

    public static void Release(X509Certificate2 certificate) => TlsMaterial.Release(certificate);

    public static X509Certificate2Collection LoadRoots(byte[] caPem) => TlsMaterial.LoadRoots(caPem);
}
