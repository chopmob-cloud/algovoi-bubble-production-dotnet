using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using AlgoVoi.BubbleProduction.Production;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class MetricsHttpTests
{
    private static ProductionMetrics MetricsWithOneRefusal()
    {
        var metrics = new ProductionMetrics();
        metrics.Inc("broker_refusals_total", 1, "bad_auth");
        return metrics;
    }

    private static (MetricsHTTPServer Server, string Host, int Port) StartedServer(
        ProductionMetrics? metrics = null,
        int? maxConnections = null)
    {
        var options = maxConnections.HasValue
            ? MetricsHTTPServerOptions.WithMaxConnections(maxConnections.Value)
            : null;
        var server = new MetricsHTTPServer(
            metrics ?? MetricsWithOneRefusal(),
            "127.0.0.1",
            0,
            options);
        server.Start();
        var (host, port) = server.Address();
        return (server, host, port);
    }

    private static string SendRequest(string host, int port, string request)
    {
        using var client = new TcpClient();
        client.Connect(host, port);
        client.ReceiveTimeout = 3000;
        using var stream = client.GetStream();
        var bytes = Encoding.UTF8.GetBytes(request);
        stream.Write(bytes, 0, bytes.Length);
        using var output = new MemoryStream();
        var buffer = new byte[4096];
        try
        {
            while (true)
            {
                var count = stream.Read(buffer, 0, buffer.Length);
                if (count <= 0)
                {
                    break;
                }

                output.Write(buffer, 0, count);
            }
        }
        catch (IOException)
        {
        }

        return Encoding.UTF8.GetString(output.ToArray());
    }

    [Fact]
    public void ServesAndBoundsRequests()
    {
        var (server, host, port) = StartedServer();
        try
        {
            var longPath = "/metrics?" + new string('x', 130);
            var cases = new (string Request, string Status, string? Kind)[]
            {
                ("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "200 OK", "200"),
                ("HEAD /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "200 OK", "head"),
                ("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "404 Not Found", "404"),
                ("GET /metrics/extra HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "404 Not Found", "404"),
                ($"GET {longPath} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "404 Not Found", "404"),
                ("POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "405 Method Not Allowed", "405"),
                ("PUT /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "405 Method Not Allowed", "405"),
                ("DELETE /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "405 Method Not Allowed", "405"),
                ("PATCH /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "405 Method Not Allowed", "405"),
                ("BREW /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "501 Not Implemented", "501"),
                ("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "200 OK", "200"),
            };

            foreach (var (request, status, kind) in cases)
            {
                var response = SendRequest(host, port, request);
                var separator = response.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                Assert.True(separator >= 0, $"malformed response: {response}");
                var head = response[..separator];
                var body = response[(separator + 4)..];
                Assert.StartsWith($"HTTP/1.1 {status}\r\n", head);
                Assert.Contains("Cache-Control: no-store", head);
                Assert.Contains("Server: bubble-metrics", head);
                switch (kind)
                {
                    case "200":
                        Assert.Contains(
                            "Content-Type: text/plain; version=0.0.4; charset=utf-8",
                            head);
                        Assert.Contains($"Content-Length: {Encoding.UTF8.GetByteCount(body)}", head);
                        Assert.Equal("broker_refusals_total{reason=\"bad_auth\"} 1\n", body);
                        break;
                    case "head":
                        Assert.Contains(
                            "Content-Type: text/plain; version=0.0.4; charset=utf-8",
                            head);
                        Assert.Empty(body);
                        Assert.Contains("Content-Length: ", head);
                        Assert.DoesNotContain("Content-Length: 0\r\n", head);
                        break;
                    case "404":
                        Assert.Contains("Content-Type: text/plain; charset=utf-8", head);
                        Assert.Equal("not found\n", body);
                        break;
                    case "405":
                        Assert.Contains("Allow: GET, HEAD", head);
                        Assert.Contains("Content-Type: text/plain; charset=utf-8", head);
                        Assert.Equal("method not allowed\n", body);
                        break;
                    case "501":
                        Assert.Contains("Content-Type: text/plain; charset=utf-8", head);
                        Assert.Equal("unsupported method\n", body);
                        Assert.DoesNotContain("Allow:", head);
                        break;
                    default:
                        Assert.Fail("unknown case kind");
                        break;
                }

                if (status.StartsWith("404", StringComparison.Ordinal) ||
                    status.StartsWith("501", StringComparison.Ordinal))
                {
                    Assert.DoesNotContain("Allow:", head);
                }
            }
        }
        finally
        {
            server.Stop();
        }
    }

    [Fact]
    public void MalformedRequestReturns400()
    {
        var (server, host, port) = StartedServer();
        try
        {
            var response = SendRequest(host, port, "GARBAGE\r\n\r\n");
            var separator = response.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            Assert.True(separator >= 0, response);
            Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", response[..separator]);
            Assert.Equal("bad request\n", response[(separator + 4)..]);
        }
        finally
        {
            server.Stop();
        }
    }

    [Fact]
    public void ValidationAndLifecycle()
    {
        var metrics = MetricsWithOneRefusal();
        Assert.Equal(
            "metrics must be ProductionMetrics",
            Assert.Throws<MetricsHttpException>(() =>
                new MetricsHTTPServer(null, "127.0.0.1", 0)).Message);
        Assert.Equal(
            "host must be a non-empty string",
            Assert.Throws<MetricsHttpException>(() =>
                new MetricsHTTPServer(metrics, string.Empty, 0)).Message);

        foreach (var badPort in new[] { -1, 65536 })
        {
            Assert.Equal(
                "port must be 0..65535",
                Assert.Throws<MetricsHttpException>(() =>
                    new MetricsHTTPServer(metrics, "127.0.0.1", badPort)).Message);
        }

        foreach (var maxConnections in new[] { 0, -1 })
        {
            Assert.Equal(
                "max_connections must be a positive int",
                Assert.Throws<MetricsHttpException>(() =>
                    new MetricsHTTPServer(
                        metrics,
                        "127.0.0.1",
                        0,
                        MetricsHTTPServerOptions.WithMaxConnections(maxConnections))).Message);
        }

        var server = new MetricsHTTPServer(metrics, "127.0.0.1", 0);
        Assert.Equal(
            "metrics server is not listening",
            Assert.Throws<MetricsHttpException>(() => server.Address()).Message);
        server.Stop();
        server.Start();
        Assert.Equal(
            "metrics server already started",
            Assert.Throws<MetricsHttpException>(() => server.Start()).Message);
        var (host, port) = server.Address();
        Assert.Equal("127.0.0.1", host);
        server.Stop();
        Assert.Equal(
            "metrics server is not listening",
            Assert.Throws<MetricsHttpException>(() => server.Address()).Message);
        server.Stop();

        var restarted = new MetricsHTTPServer(metrics, host, port);
        try
        {
            restarted.Start();
            var (_, restartedPort) = restarted.Address();
            Assert.Equal(port, restartedPort);
            var response = SendRequest(
                host,
                restartedPort,
                "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200 OK\r\n", response);
        }
        finally
        {
            restarted.Stop();
        }
    }

    [Fact]
    public async Task StopClosesActiveConnection()
    {
        var (server, host, port) = StartedServer();
        using var client = new TcpClient();
        client.Connect(host, port);
        using var stream = client.GetStream();
        stream.Write(Encoding.UTF8.GetBytes("GET /me"));
        Thread.Sleep(100);
        var started = Stopwatch.StartNew();
        server.Stop();
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(2), $"stop took {started.Elapsed}");
        var buffer = new byte[16];
        var readTask = stream.ReadAsync(buffer.AsMemory(0, buffer.Length)).AsTask();
        try
        {
            var count = await readTask.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(0, count);
        }
        catch (TimeoutException)
        {
            Assert.Fail("connection remained open after server stop");
        }
        catch (Exception ex) when (ex is IOException or SocketException)
        {
            // A peer reset is also proof the server closed the active connection.
        }
    }

    [Fact]
    public async Task BoundsConnections()
    {
        var (server, host, port) = StartedServer(maxConnections: 1);
        try
        {
            using var first = new TcpClient();
            first.Connect(host, port);
            first.ReceiveTimeout = 3000;
            // Let the accept loop register the first connection before the
            // second one arrives, even under full-suite parallel load.
            Thread.Sleep(500);
            using var second = new TcpClient();
            second.Connect(host, port);
            second.ReceiveTimeout = 3000;
            using var secondStream = second.GetStream();
            var buffer = new byte[8];
            var readTask = secondStream.ReadAsync(buffer.AsMemory(0, buffer.Length)).AsTask();
            var closed = false;
            try
            {
                // Longer than a loaded accept loop needs to refuse, but below
                // the 5 s idle timeout so a missing cap still leaves this pending.
                var count = await readTask.WaitAsync(TimeSpan.FromSeconds(3));
                Assert.True(count == 0, $"capped connection returned {count} bytes");
                closed = true;
            }
            catch (TimeoutException)
            {
            }
            catch (Exception ex) when (ex is IOException or SocketException)
            {
                closed = true;
            }

            // A refused capped connection is closed immediately. With the cap
            // removed the server accepts it and waits for a request, so the
            // read stays pending and this assertion fails.
            Assert.True(closed, "capped connection remained open");

            using var firstStream = first.GetStream();
            var request = Encoding.UTF8.GetBytes("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
            firstStream.Write(request, 0, request.Length);
            var firstBuffer = new byte[128];
            var firstCount = firstStream.Read(firstBuffer, 0, firstBuffer.Length);
            Assert.True(firstCount > 0, "admitted connection was not served");
            Assert.StartsWith("HTTP/1.1 200 OK", Encoding.UTF8.GetString(firstBuffer, 0, firstCount));
        }
        finally
        {
            server.Stop();
        }
    }

    [Fact]
    public async Task SlowHeaderClientTimesOutWithoutBlockingNormalRequest()
    {
        var (server, host, port) = StartedServer();
        try
        {
            var slow = Task.Run(() =>
            {
                using var client = new TcpClient();
                client.Connect(host, port);
                using var stream = client.GetStream();
                client.ReceiveTimeout = 2000;
                var started = Stopwatch.StartNew();
                var writeFailed = false;
                for (var i = 0; i < 300; i++)
                {
                    try
                    {
                        stream.Write([(byte)'A'], 0, 1);
                    }
                    catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
                    {
                        writeFailed = true;
                        break;
                    }

                    if (started.Elapsed > TimeSpan.FromSeconds(12))
                    {
                        Assert.Fail("slow header connection was not closed");
                    }

                    Thread.Sleep(50);
                }

                Assert.True(writeFailed, $"slow header connection remained writable (elapsed {started.Elapsed})");
                var elapsed = started.Elapsed;
                Assert.True(elapsed >= TimeSpan.FromSeconds(2), $"slow header connection closed too early: {elapsed}");
                Assert.True(elapsed <= TimeSpan.FromSeconds(8), $"slow header connection took {elapsed}");
                var buffer = new byte[8];
                try
                {
                    var count = stream.Read(buffer, 0, buffer.Length);
                    if (count > 0)
                    {
                        Assert.Fail($"slow client received {count} bytes");
                    }
                }
                catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
                {
                }

                return elapsed;
            });

            Thread.Sleep(200);
            var during = SendRequest(
                host,
                port,
                "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            var duringSeparator = during.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            Assert.True(duringSeparator >= 0, during);
            Assert.Equal(
                "broker_refusals_total{reason=\"bad_auth\"} 1\n",
                during[(duringSeparator + 4)..]);

            var elapsed = await slow;
            Assert.True(elapsed >= TimeSpan.FromSeconds(2));

            var after = SendRequest(
                host,
                port,
                "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200 OK\r\n", after);
            var afterSeparator = after.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            Assert.Equal(
                "broker_refusals_total{reason=\"bad_auth\"} 1\n",
                after[(afterSeparator + 4)..]);
        }
        finally
        {
            server.Stop();
        }
    }
}
