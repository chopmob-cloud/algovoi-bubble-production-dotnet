using System.Net;
using System.Net.Sockets;
using System.Text;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Metrics HTTP server validation, start or address refusal.</summary>
public sealed class MetricsHttpException : Exception
{
    public MetricsHttpException(string message) : base(message)
    {
    }
}

/// <summary>Configures the metrics HTTP server.</summary>
public sealed class MetricsHTTPServerOptions
{
    /// <summary>Maximum concurrently admitted connections; null selects the default (64).</summary>
    public int? MaxConnections { get; init; }

    /// <summary>Returns options with an explicit connection cap.</summary>
    public static MetricsHTTPServerOptions WithMaxConnections(int maxConnections) =>
        new() { MaxConnections = maxConnections };
}

/// <summary>
/// Read-only bounded Prometheus metrics HTTP endpoint. Serves only
/// <c>GET</c>/<c>HEAD /metrics</c> on an operator-supplied address.
/// </summary>
public sealed class MetricsHTTPServer : IDisposable
{
    /// <summary>Maximum request-target length accepted for <c>/metrics</c>.</summary>
    public const int MaxPath = 128;

    /// <summary>Default maximum concurrently admitted connections.</summary>
    public const int MaxConnectionsDefault = 64;

    /// <summary>Socket timeout in seconds (header read and write).</summary>
    public const double SocketTimeoutSeconds = 5.0;

    private const int MaxRequestHeadBytes = 65536;
    private const string TextPlain = "text/plain; charset=utf-8";
    private const string MetricsContentType = "text/plain; version=0.0.4; charset=utf-8";

    private readonly object _gate = new();
    private readonly ProductionMetrics _metrics;
    private readonly string _host;
    private readonly int _port;
    private readonly int _maxConnections;
    private readonly Dictionary<long, TcpClient> _clients = new();

    private bool _started;
    private volatile bool _closed;
    private TcpListener? _listener;
    private Thread? _acceptThread;
    private string? _localHost;
    private int _localPort;
    private long _nextId;

    /// <summary>Validates and constructs a metrics HTTP server.</summary>
    public MetricsHTTPServer(
        ProductionMetrics? metrics,
        string? host = "127.0.0.1",
        int port = 0,
        MetricsHTTPServerOptions? options = null)
    {
        if (metrics is null)
        {
            throw new MetricsHttpException("metrics must be ProductionMetrics");
        }

        if (string.IsNullOrEmpty(host))
        {
            throw new MetricsHttpException("host must be a non-empty string");
        }

        if (port < 0 || port > 65535)
        {
            throw new MetricsHttpException("port must be 0..65535");
        }

        var maxConnections = options?.MaxConnections ?? MaxConnectionsDefault;
        if (maxConnections < 1)
        {
            throw new MetricsHttpException("max_connections must be a positive int");
        }

        _metrics = metrics;
        _host = host;
        _port = port;
        _maxConnections = maxConnections;
    }

    /// <summary>Begins listening; refuses if already started or bind fails.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_started)
            {
                throw new MetricsHttpException("metrics server already started");
            }

            IPAddress address;
            try
            {
                address = ResolveHost(_host);
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
                throw new MetricsHttpException(ex.Message);
            }

            var listener = new TcpListener(address, _port);
            try
            {
                listener.Start(16);
            }
            catch (Exception ex) when (ex is SocketException or InvalidOperationException)
            {
                throw new MetricsHttpException(ex.Message);
            }

            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            _listener = listener;
            _localHost = endpoint.Address.ToString();
            _localPort = endpoint.Port;
            _started = true;
            _closed = false;
            _clients.Clear();
            _acceptThread = new Thread(() => AcceptLoop(listener))
            {
                IsBackground = true,
                Name = "bubble-metrics-accept",
            };
            _acceptThread.Start();
        }
    }

    /// <summary>Reports the bound host and port.</summary>
    public (string Host, int Port) Address()
    {
        lock (_gate)
        {
            if (!_started || _localHost is null)
            {
                throw new MetricsHttpException("metrics server is not listening");
            }

            return (_localHost, _localPort);
        }
    }

    /// <summary>Closes the listener and all active connections.</summary>
    public void Stop()
    {
        TcpListener? listener;
        Thread? thread;
        List<TcpClient> clients;
        lock (_gate)
        {
            if (!_started)
            {
                return;
            }

            _started = false;
            _closed = true;
            listener = _listener;
            thread = _acceptThread;
            _listener = null;
            _acceptThread = null;
            _localHost = null;
            _localPort = 0;
            clients = _clients.Values.ToList();
            _clients.Clear();
        }

        try
        {
            listener?.Stop();
        }
        catch (SocketException)
        {
        }

        foreach (var client in clients)
        {
            try
            {
                client.Close();
            }
            catch (Exception)
            {
            }
        }

        if (thread is not null && thread != Thread.CurrentThread)
        {
            thread.Join(5000);
        }
    }

    /// <summary>Stops the server.</summary>
    public void Dispose() => Stop();

    private static IPAddress ResolveHost(string host)
    {
        if (IPAddress.TryParse(host, out var parsed))
        {
            return parsed;
        }

        var addresses = Dns.GetHostAddresses(host);
        if (addresses.Length == 0)
        {
            throw new ArgumentException("host did not resolve");
        }

        foreach (var address in addresses)
        {
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                return address;
            }
        }

        return addresses[0];
    }

    private void AcceptLoop(TcpListener listener)
    {
        while (!_closed)
        {
            TcpClient client;
            try
            {
                client = listener.AcceptTcpClient();
            }
            catch (SocketException)
            {
                if (_closed)
                {
                    break;
                }

                Thread.Sleep(2);
                continue;
            }
            catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
            {
                break;
            }

            if (_closed)
            {
                CloseQuietly(client);
                break;
            }

            long id;
            lock (_gate)
            {
                if (_closed)
                {
                    break;
                }

                if (_clients.Count >= _maxConnections)
                {
                    CloseQuietly(client);
                    continue;
                }

                id = _nextId++;
                _clients[id] = client;
            }

            var connectionId = id;
            var handler = new Thread(() => HandleConnection(client, connectionId))
            {
                IsBackground = true,
                Name = "bubble-metrics-connection",
            };
            try
            {
                handler.Start();
            }
            catch (Exception)
            {
                lock (_gate)
                {
                    _clients.Remove(connectionId);
                }

                CloseQuietly(client);
            }
        }
    }

    private void HandleConnection(TcpClient client, long connectionId)
    {
        try
        {
            var stream = client.GetStream();
            var head = ReadRequestHead(stream);
            if (head is null)
            {
                return;
            }

            var request = ParseRequest(head);
            Response response;
            if (request is null)
            {
                response = Response.Text(400, "bad request\n");
            }
            else
            {
                var metricsBody = Encoding.UTF8.GetBytes(_metrics.RenderPrometheus());
                response = Route(request, metricsBody);
            }

            WriteResponse(stream, response, request?.Method == "HEAD");
        }
        catch (Exception)
        {
            // Connection failures close the socket; they never alter routing.
        }
        finally
        {
            lock (_gate)
            {
                _clients.Remove(connectionId);
            }

            CloseQuietly(client);
        }
    }

    private static void CloseQuietly(TcpClient client)
    {
        try
        {
            client.Close();
        }
        catch (Exception)
        {
        }
    }

    private static int FindHeaderEnd(List<byte> buffer)
    {
        for (var i = 0; i + 3 < buffer.Count; i++)
        {
            if (buffer[i] == '\r' && buffer[i + 1] == '\n' &&
                buffer[i + 2] == '\r' && buffer[i + 3] == '\n')
            {
                return i + 4;
            }
        }

        for (var i = 0; i + 1 < buffer.Count; i++)
        {
            if (buffer[i] == '\n' && buffer[i + 1] == '\n')
            {
                return i + 2;
            }
        }

        return -1;
    }

    private static byte[]? ReadRequestHead(NetworkStream stream)
    {
        var deadline = DateTime.UtcNow.AddSeconds(SocketTimeoutSeconds);
        var buffer = new List<byte>();
        var chunk = new byte[4096];
        while (true)
        {
            var end = FindHeaderEnd(buffer);
            if (end >= 0)
            {
                return buffer.GetRange(0, end).ToArray();
            }

            var now = DateTime.UtcNow;
            if (now >= deadline)
            {
                return null;
            }

            var remaining = deadline - now;
            var timeout = (int)Math.Ceiling(remaining.TotalMilliseconds);
            if (timeout < 1)
            {
                timeout = 1;
            }

            try
            {
                stream.ReadTimeout = timeout;
                var count = stream.Read(chunk, 0, chunk.Length);
                if (count <= 0)
                {
                    return null;
                }

                for (var i = 0; i < count; i++)
                {
                    buffer.Add(chunk[i]);
                }

                if (buffer.Count > MaxRequestHeadBytes)
                {
                    return null;
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
            {
                return null;
            }
        }
    }

    private static HttpRequest? ParseRequest(byte[] head)
    {
        var text = Encoding.UTF8.GetString(head).Replace("\r\n", "\n", StringComparison.Ordinal);
        var lines = text.Split('\n');
        if (lines.Length == 0)
        {
            return null;
        }

        var parts = lines[0].Split(' ');
        if (parts.Length != 3)
        {
            return null;
        }

        var method = parts[0];
        var target = parts[1];
        var version = parts[2];
        if (!version.StartsWith("HTTP/", StringComparison.Ordinal))
        {
            return null;
        }

        if (method.Length == 0)
        {
            method = "GET";
        }

        for (var i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0)
            {
                break;
            }

            if (line.IndexOf(':') < 0)
            {
                return null;
            }
        }

        return new HttpRequest(method, target);
    }

    private static Response Route(HttpRequest request, byte[] metricsBody)
    {
        if (request.Method == "GET" || request.Method == "HEAD")
        {
            if (request.Target.Length > MaxPath || request.Target != "/metrics")
            {
                return Response.Text(404, "not found\n");
            }

            return new Response(200, metricsBody, MetricsContentType, false);
        }

        if (request.Method is "POST" or "PUT" or "DELETE" or "PATCH")
        {
            return new Response(405, Encoding.UTF8.GetBytes("method not allowed\n"), TextPlain, true);
        }

        return Response.Text(501, "unsupported method\n");
    }

    private static void WriteResponse(NetworkStream stream, Response response, bool headOnly)
    {
        stream.WriteTimeout = (int)(SocketTimeoutSeconds * 1000);
        var reason = response.Code switch
        {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            501 => "Not Implemented",
            _ => "OK",
        };

        var head = new StringBuilder();
        head.Append("HTTP/1.1 ")
            .Append(response.Code)
            .Append(' ')
            .Append(reason)
            .Append("\r\nContent-Type: ")
            .Append(response.ContentType)
            .Append("\r\nContent-Length: ")
            .Append(response.Body.Length)
            .Append("\r\nCache-Control: no-store\r\nServer: bubble-metrics\r\n");
        if (response.Allow)
        {
            head.Append("Allow: GET, HEAD\r\n");
        }

        head.Append("Connection: close\r\n\r\n");
        try
        {
            WriteAllSync(stream, Encoding.UTF8.GetBytes(head.ToString()));
            if (!headOnly)
            {
                WriteAllSync(stream, response.Body);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
        }
    }

    private static void WriteAllSync(Stream stream, byte[] data)
    {
        var offset = 0;
        while (offset < data.Length)
        {
            stream.Write(data, offset, data.Length - offset);
            offset = data.Length;
        }
    }

    private sealed record HttpRequest(string Method, string Target);

    private sealed record Response(int Code, byte[] Body, string ContentType, bool Allow)
    {
        public static Response Text(int code, string body) =>
            new(code, Encoding.UTF8.GetBytes(body), TextPlain, false);
    }
}
