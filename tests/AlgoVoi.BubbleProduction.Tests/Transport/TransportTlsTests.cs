using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Transport;

[Collection("tls-transport")]
public sealed class TransportTlsTests
{
    private static BrokerTlsServer MakeServer(
        IBrokerTlsRequestHandler handler,
        KeyDirectory keys,
        Action<BrokerTlsServerOptions>? mutate = null)
    {
        var options = new BrokerTlsServerOptions
        {
            CertFile = TransportFixtures.FixturePath("server.pem"),
            KeyFile = keys.KeyPath("server.key"),
            ClientCaFile = TransportFixtures.FixturePath("ca.pem"),
            Revocation = TransportFixtures.Checker("crl-good.pem"),
        };
        mutate?.Invoke(options);
        return new BrokerTlsServer(handler, "127.0.0.1", 0, options);
    }

    private static BrokerTlsClientTransport MakeTransport(
        int port,
        KeyDirectory keys,
        Action<BrokerTlsClientOptions>? mutate = null)
    {
        var options = new BrokerTlsClientOptions
        {
            ServerName = "127.0.0.1",
            CaFile = TransportFixtures.FixturePath("ca.pem"),
            CertFile = TransportFixtures.FixturePath("client.pem"),
            KeyFile = keys.KeyPath("client.key"),
            Revocation = TransportFixtures.Checker("crl-good.pem"),
        };
        mutate?.Invoke(options);
        return new BrokerTlsClientTransport("127.0.0.1", port, options);
    }

    private static X509Certificate2 ClientCertificate(string certName, string keyName, KeyDirectory keys) =>
        TlsMaterialAccess.LoadClientCertificate(
            TransportFixtures.FixtureBytes(certName),
            File.ReadAllBytes(keys.KeyPath(keyName)));

    private static byte[] RawTlsRequest(
        int port,
        byte[]? payload,
        string? certName,
        string? keyName,
        KeyDirectory keys,
        int timeoutMs = 4000)
    {
        X509Certificate2? certificate = null;
        try
        {
            using var tcp = new TcpClient();
            tcp.Connect(IPAddress.Loopback, port);
            certificate = certName is not null && keyName is not null
                ? ClientCertificate(certName, keyName, keys)
                : null;
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = false,
            };
            if (certificate is not null)
            {
                options.ClientCertificates = new X509CertificateCollection { certificate };
            }

            try
            {
                ssl.AuthenticateAsClient(options);
            }
            catch (Exception)
            {
                return [];
            }

            if (payload is not null)
            {
                var data = new byte[payload.Length + 1];
                payload.CopyTo(data, 0);
                data[^1] = 0x0a;
                try
                {
                    ssl.Write(data, 0, data.Length);
                    ssl.Flush();
                }
                catch (Exception)
                {
                    return [];
                }
            }

            tcp.GetStream().ReadTimeout = timeoutMs;
            var output = new List<byte>();
            var buffer = new byte[4096];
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

                output.AddRange(buffer.AsSpan(0, count).ToArray());
            }

            return output.ToArray();
        }
        catch (Exception)
        {
            return [];
        }
        finally
        {
            if (certificate is not null)
            {
                TlsMaterialAccess.Release(certificate);
                certificate.Dispose();
            }
        }
    }

    private static SslProtocols RawTlsHandshake(int port, KeyDirectory keys, SslProtocols versions)
    {
        X509Certificate2? certificate = null;
        try
        {
            using var tcp = new TcpClient();
            tcp.Connect(IPAddress.Loopback, port);
            certificate = ClientCertificate("client.pem", "client.key", keys);
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                ClientCertificates = new X509CertificateCollection { certificate },
                EnabledSslProtocols = versions,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = false,
            });
            return ssl.SslProtocol;
        }
        finally
        {
            if (certificate is not null)
            {
                TlsMaterialAccess.Release(certificate);
                certificate.Dispose();
            }
        }
    }

    private static (byte[] Output, TimeSpan Elapsed) RawTricleRequest(int port, byte[] payload, KeyDirectory keys)
    {
        var started = Stopwatch.StartNew();
        X509Certificate2? certificate = null;
        try
        {
            using var tcp = new TcpClient();
            tcp.Connect(IPAddress.Loopback, port);
            certificate = ClientCertificate("client.pem", "client.key", keys);
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                ClientCertificates = new X509CertificateCollection { certificate },
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = false,
            });
            ssl.Write(payload, 0, payload.Length);
            ssl.Flush();
            var output = new List<byte>();
            var deadline = DateTime.UtcNow + TimeSpan.FromMilliseconds(2500);
            var buffer = new byte[64];
            while (DateTime.UtcNow < deadline)
            {
                Thread.Sleep(50);
                try
                {
                    ssl.Write(payload, 0, payload.Length);
                    ssl.Flush();
                }
                catch (Exception)
                {
                    break;
                }

                try
                {
                    tcp.GetStream().ReadTimeout = 20;
                    var count = ssl.Read(buffer, 0, buffer.Length);
                    if (count == 0)
                    {
                        break;
                    }

                    output.AddRange(buffer.AsSpan(0, count).ToArray());
                }
                catch (IOException)
                {
                }
                catch (Exception)
                {
                    break;
                }
            }

            return (output.ToArray(), started.Elapsed);
        }
        catch (Exception)
        {
            return ([], started.Elapsed);
        }
        finally
        {
            if (certificate is not null)
            {
                TlsMaterialAccess.Release(certificate);
                certificate.Dispose();
            }
        }
    }

    private static BrokerTlsException ExpectBase(Action call, string want)
    {
        var error = Assert.Throws<BrokerTlsException>(call);
        Assert.Equal(BrokerTlsErrorKind.Base, error.Kind);
        Assert.Contains(want, error.Message);
        return error;
    }

    [Fact]
    public void RoundTripLifecycle()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys);
        var notStarted = Assert.Throws<BrokerTlsException>(() => server.Port);
        Assert.Contains("broker TLS server is not started", notStarted.Message);
        server.Start();
        var port = server.Port;
        Assert.True(port > 0);
        ExpectBase(() => server.Start(), "broker TLS server already started");
        var transport = MakeTransport(port, keys);
        var response = transport.Exchange(TransportFixtures.BrokerRequest("app-a", "hello"));
        Assert.Equal(CanonKind.Bool, response.ObjectValue["ok"].Kind);
        Assert.True(response.ObjectValue["ok"].BoolValue);
        Assert.Equal(string.Empty, response.ObjectValue["error"].StringValue);
        Assert.True(response.ObjectValue["payload"].ObjectValue["ok"].BoolValue);
        Assert.Equal(1, handler.Calls);
        server.Stop();
        server.Stop();
        var stopped = Assert.Throws<BrokerTlsException>(() => server.Port);
        Assert.Contains("broker TLS server is not started", stopped.Message);
    }

    [Fact]
    public void RefusesPlaintextMissingAndUntrustedClientCert()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys);
        server.Start();
        var port = server.Port;
        var payload = TransportFixtures.CanonicalRequest("app-a", "hello");

        var answer = new List<byte>();
        using (var plain = new TcpClient())
        {
            plain.Connect(IPAddress.Loopback, port);
            plain.GetStream().ReadTimeout = 2000;
            var withNewline = new byte[payload.Length + 1];
            payload.CopyTo(withNewline, 0);
            withNewline[^1] = 0x0a;
            plain.GetStream().Write(withNewline, 0, withNewline.Length);
            plain.GetStream().Flush();
            var buffer = new byte[1024];
            while (true)
            {
                int count;
                try
                {
                    count = plain.GetStream().Read(buffer, 0, buffer.Length);
                }
                catch (Exception)
                {
                    break;
                }

                if (count == 0)
                {
                    break;
                }

                answer.AddRange(buffer.AsSpan(0, count).ToArray());
            }
        }

        Assert.True(answer.Count == 0 || answer[0] == 0x15, $"plaintext answer {Bytes.BytesToHex(answer.ToArray())}");
        var noCert = RawTlsRequest(port, payload, null, null, keys);
        Assert.Empty(noCert);
        var untrusted = RawTlsRequest(port, payload, "wrong-client.pem", "wrong-client.key", keys);
        Assert.Empty(untrusted);
        Assert.Equal(0, handler.Calls);
        var live = MakeTransport(port, keys).Exchange(TransportFixtures.BrokerRequest("app-a", "probe"));
        Assert.True(live.ObjectValue["ok"].BoolValue);
        server.Stop();
    }

    [Fact]
    public void RefusesBadClientCertCnEkuDupAndExpiry()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys);
        server.Start();
        var port = server.Port;
        var payload = TransportFixtures.CanonicalRequest("app-a", "hello");
        var pairs = new (string Cert, string Key)[]
        {
            ("client-wrong-eku.pem", "client-wrong-eku.key"),
            ("client-expired.pem", "client-expired.key"),
            ("client-no-cn.pem", "client-no-cn.key"),
            ("client-dup-cn.pem", "client-dup-cn.key"),
            ("client-wrong-cn.pem", "client-wrong-cn.key"),
        };
        foreach (var pair in pairs)
        {
            var certPath = TransportFixtures.FixturePath(pair.Cert);
            var keyPath = keys.KeyPath(pair.Key);
            var transport = MakeTransport(port, keys, options =>
            {
                options.CertFile = certPath;
                options.KeyFile = keyPath;
            });
            var error = Assert.Throws<BrokerTlsException>(
                () => transport.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
            Assert.True(
                error.Kind == BrokerTlsErrorKind.Client,
                $"{pair.Cert}: {error.Kind} {error.Message}");
            var raw = RawTlsRequest(port, payload, pair.Cert, pair.Key, keys);
            Assert.Empty(raw);
        }

        Assert.Equal(0, handler.Calls);
        var live = MakeTransport(port, keys).Exchange(TransportFixtures.BrokerRequest("app-a", "probe"));
        Assert.True(live.ObjectValue["ok"].BoolValue);
        server.Stop();
    }

    [Fact]
    public void CallerMustMatchPeerCommonName()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys);
        server.Start();
        var port = server.Port;
        var payload = TransportFixtures.CanonicalRequest("app-a", "hello");
        var wrongCn = RawTlsRequest(port, payload, "client-wrong-cn.pem", "client-wrong-cn.key", keys);
        Assert.Empty(wrongCn);
        var spoofed = TransportFixtures.CanonicalRequest("app-b", "hello");
        var answer = RawTlsRequest(port, spoofed, "client.pem", "client.key", keys);
        Assert.Empty(answer);
        Assert.Equal(0, handler.Calls);
        var live = MakeTransport(port, keys).Exchange(TransportFixtures.BrokerRequest("app-a", "probe"));
        Assert.True(live.ObjectValue["ok"].BoolValue);
        server.Stop();
    }

    [Fact]
    public void RefusesMalformedAndOversizedRequests()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys, options => options.MaxRequestBytes = 256);
        server.Start();
        var port = server.Port;
        foreach (var bad in new[]
        {
            "not json",
            "[]",
            "{\"payload\":\"not-an-object\"}",
            "{\"payload\":{}}",
            "{\"payload\":{\"caller_id\":\"\"}}",
            "{\"payload\":{\"caller_id\":5}}",
            "{\"unrelated\":true}",
        })
        {
            var answer = RawTlsRequest(port, Encoding.UTF8.GetBytes(bad), "client.pem", "client.key", keys);
            Assert.Empty(answer);
        }

        var big = TransportFixtures.CanonicalRequest("app-a", new string('a', 400));
        Assert.True(big.Length > 256);
        var oversized = RawTlsRequest(port, big, "client.pem", "client.key", keys);
        Assert.Empty(oversized);
        Assert.Equal(0, handler.Calls);
        server.Stop();
    }

    [Fact]
    public void RefusesRevokedServerAndClientCertificates()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys);
        server.Start();
        var port = server.Port;
        var revokedServer = MakeTransport(port, keys, options =>
            options.Revocation = TransportFixtures.Checker("crl-revoked.pem"));
        var serverError = Assert.Throws<BrokerTlsException>(
            () => revokedServer.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
        Assert.Equal(BrokerTlsErrorKind.Client, serverError.Kind);
        server.Stop();

        using var second = MakeServer(handler, keys, options =>
            options.Revocation = TransportFixtures.Checker("crl-revoked-client.pem"));
        second.Start();
        var secondPort = second.Port;
        var client = MakeTransport(secondPort, keys);
        var clientError = Assert.Throws<BrokerTlsException>(
            () => client.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
        Assert.Equal(BrokerTlsErrorKind.Client, clientError.Kind);
        Assert.Equal(0, handler.Calls);
        second.Stop();
    }

    [Fact]
    public void RefusesBadServerCertificatesAndTls12()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        foreach (var pair in new[]
        {
            ("server-wrong-san.pem", "server-wrong-san.key"),
            ("server-wrong-eku.pem", "server-wrong-eku.key"),
            ("server-expired.pem", "server-expired.key"),
        })
        {
            var certPath = TransportFixtures.FixturePath(pair.Item1);
            var keyPath = keys.KeyPath(pair.Item2);
            using var server = MakeServer(handler, keys, options =>
            {
                options.CertFile = certPath;
                options.KeyFile = keyPath;
            });
            server.Start();
            var port = server.Port;
            var transport = MakeTransport(port, keys);
            var error = Assert.Throws<BrokerTlsException>(
                () => transport.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
            Assert.Equal(BrokerTlsErrorKind.Client, error.Kind);
            server.Stop();
        }

        using var tls12Server = new RawTlsPeer(RawTlsPeer.Mode.Silent, tls12: true, requireClient: false, recordHandshake: true);
        var tls12Transport = MakeTransport(tls12Server.Port, keys);
        var tls12Error = Assert.Throws<BrokerTlsException>(
            () => tls12Transport.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
        Assert.Equal(BrokerTlsErrorKind.Client, tls12Error.Kind);
        Assert.False(tls12Server.WaitHandshakeResult(TimeSpan.FromSeconds(3)));

        using var server13 = MakeServer(handler, keys);
        server13.Start();
        var port13 = server13.Port;
        var handshakeOk = false;
        try
        {
            _ = RawTlsHandshake(port13, keys, SslProtocols.Tls12);
            handshakeOk = true;
        }
        catch (Exception)
        {
        }

        Assert.False(handshakeOk);
        server13.Stop();
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public void RefusesBadResponseShapes()
    {
        using var keys = new KeyDirectory();
        var cases = new (byte[] Response, string Want)[]
        {
            (Encoding.ASCII.GetBytes("not json\n"), "broker response is not JSON"),
            (Encoding.ASCII.GetBytes("[1,2]\n"), "broker response is not an object"),
            ([], "broker returned no response"),
            (Enumerable.Repeat((byte)'a', BrokerTls.MaxResponseBytes + 1).ToArray(), "broker response is too large"),
        };
        foreach (var item in cases)
        {
            using var server = new RawTlsPeer(RawTlsPeer.Mode.Responding, item.Response, tls12: false, requireClient: true);
            var transport = MakeTransport(server.Port, keys);
            var error = Assert.Throws<BrokerTlsException>(
                () => transport.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
            Assert.Equal(BrokerTlsErrorKind.Auth, error.Kind);
            Assert.Contains(item.Want, error.Message);
        }
    }

    [Fact]
    public void ExchangeEnforcesDeadlineAgainstTrickledBytes()
    {
        using var keys = new KeyDirectory();
        using var server = new RawTlsPeer(RawTlsPeer.Mode.Trickle, tls12: false, requireClient: true);
        var config = TransportFixtures.ChannelConfig(server.Port, keys.KeyPath("client.key"), timeout: 0.5, maxResponseBytes: 4096);
        var started = Stopwatch.StartNew();
        var error = Assert.Throws<TlsChannelException>(
            () => TlsChannel.Exchange(config, "x"u8.ToArray(), TransportFixtures.Checker("crl-good.pem")));
        Assert.Contains("deadline", error.Message);
        Assert.True(started.Elapsed < TimeSpan.FromMilliseconds(1200), $"deadline not enforced: {started.Elapsed}");
    }

    [Fact]
    public void ClientAndServerEnforceDeadlines()
    {
        using var keys = new KeyDirectory();
        using var silent = new RawTlsPeer(RawTlsPeer.Mode.Silent, tls12: false, requireClient: true);
        var client = MakeTransport(silent.Port, keys, options => options.Timeout = 0.6);
        var started = Stopwatch.StartNew();
        var error = Assert.Throws<BrokerTlsException>(
            () => client.Exchange(TransportFixtures.BrokerRequest("app-a", "hello")));
        Assert.Contains("broker TLS transport failed", error.Message);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5));

        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys, options => options.RequestTimeout = 0.5);
        server.Start();
        var port = server.Port;
        started.Restart();
        var raw = RawTlsRequest(port, null, "client.pem", "client.key", keys, timeoutMs: 5000);
        Assert.Empty(raw);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(4));

        var (trickled, elapsed) = RawTricleRequest(port, "x"u8.ToArray(), keys);
        Assert.Empty(trickled);
        Assert.True(elapsed < TimeSpan.FromMilliseconds(1500), $"trickled bytes extended deadline: {elapsed}");
        server.Stop();
    }

    [Fact]
    public void ReleasesConnectionSlots()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys, options =>
        {
            options.MaxConnections = 1;
            options.RequestTimeout = 1.0;
        });
        server.Start();
        var port = server.Port;
        var valid = TransportFixtures.CanonicalRequest("app-a", "hello");
        var ok = RawTlsRequest(port, valid, "client.pem", "client.key", keys);
        var trimmed = ok.Where(value => value != (byte)'\n').ToArray();
        var parsed = Canon.Loads(Encoding.UTF8.GetString(trimmed));
        Assert.True(parsed.ObjectValue["ok"].BoolValue);
        var bad = RawTlsRequest(port, Encoding.ASCII.GetBytes("not json"), "client.pem", "client.key", keys, timeoutMs: 3000);
        Assert.Empty(bad);
        var idle = RawTlsRequest(port, null, "client.pem", "client.key", keys, timeoutMs: 3000);
        Assert.Empty(idle);
        var response = MakeTransport(port, keys).Exchange(TransportFixtures.BrokerRequest("app-a", "slot-release"));
        Assert.True(response.ObjectValue["ok"].BoolValue);
        server.Stop();
    }

    [Fact]
    public void RefusedConnectionsHoldSlots()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys, options =>
        {
            options.MaxConnections = 1;
            options.RequestTimeout = 5.0;
        });
        server.Start();
        var port = server.Port;
        var sockets = new List<TcpClient>();
        TcpClient Connect()
        {
            var tcp = new TcpClient();
            tcp.Connect(IPAddress.Loopback, port);
            return tcp;
        }

        bool WaitClosed(TcpClient connection)
        {
            connection.GetStream().ReadTimeout = 500;
            var buffer = new byte[1];
            try
            {
                var count = connection.GetStream().Read(buffer, 0, 1);
                return count == 0;
            }
            catch (IOException)
            {
                return false;
            }
            catch (Exception)
            {
                return true;
            }
        }

        var first = Connect();
        Thread.Sleep(50);
        Assert.False(WaitClosed(first), "first connection should hold the slot");
        sockets.Add(first);
        var second = Connect();
        Thread.Sleep(50);
        Assert.True(WaitClosed(second), "second connection should be refused");
        sockets.Add(second);
        var third = Connect();
        Thread.Sleep(50);
        Assert.True(WaitClosed(third), "third connection should be refused");
        sockets.Add(third);
        foreach (var socket in sockets)
        {
            try
            {
                socket.Client.Shutdown(SocketShutdown.Both);
            }
            catch (Exception)
            {
            }

            socket.Dispose();
        }

        server.Stop();
    }

    [Fact]
    public void ServerPinsTls13AndDisablesSessionTickets()
    {
        using var keys = new KeyDirectory();
        var handler = new TestBrokerHandler();
        using var server = MakeServer(handler, keys);
        server.Start();
        var port = server.Port;
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var protocol = RawTlsHandshake(port, keys, SslProtocols.Tls13);
            Assert.Equal(SslProtocols.Tls13, protocol);
        }

        Assert.Equal(0, handler.Calls);
        server.Stop();
    }

    [Fact]
    public void HostileConfigurationRefused()
    {
        using var keys = new KeyDirectory();
        void ClientError(string host, int port, Action<BrokerTlsClientOptions> mutate, string want)
        {
            var options = new BrokerTlsClientOptions
            {
                ServerName = "127.0.0.1",
                CaFile = TransportFixtures.FixturePath("ca.pem"),
                CertFile = TransportFixtures.FixturePath("client.pem"),
                KeyFile = keys.KeyPath("client.key"),
                Revocation = TransportFixtures.Checker("crl-good.pem"),
            };
            mutate(options);
            ExpectBase(() => new BrokerTlsClientTransport(host, port, options), want);
        }

        ClientError("bad\thost", 443, _ => { }, "host must be a bounded string without control characters");
        ClientError("127.0.0.1", 0, _ => { }, "port is out of range");
        ClientError("127.0.0.1", 70000, _ => { }, "port is out of range");
        ClientError("127.0.0.1", 443, options => options.ServerName = " bad", "server_name must be a bounded string");
        ClientError("127.0.0.1", 443, options => options.CaFile = TransportFixtures.FixturePath("missing.pem"), "ca_file must name an existing file");
        ClientError("127.0.0.1", 443, options => options.CertFile = TransportFixtures.FixturePath("missing.pem"), "certfile must name an existing file");
        ClientError("127.0.0.1", 443, options => options.KeyFile = TransportFixtures.FixturePath("missing.pem"), "keyfile must name an existing file");
        ClientError("127.0.0.1", 443, options => options.Timeout = 0.0, "timeout must be a positive finite number");
        ClientError("127.0.0.1", 443, options => options.Timeout = 1e30, "timeout must not exceed 31536000 seconds");
        ClientError("127.0.0.1", 443, options => options.Revocation = null, "TLS client revocation configuration failed");
        ClientError("127.0.0.1", 443, options => options.KeyFile = keys.KeyPath("server.key"), "TLS client configuration failed");

        var handler = new TestBrokerHandler();
        void ServerError(string host, int port, Action<BrokerTlsServerOptions> mutate, string want)
        {
            var options = new BrokerTlsServerOptions
            {
                CertFile = TransportFixtures.FixturePath("server.pem"),
                KeyFile = keys.KeyPath("server.key"),
                ClientCaFile = TransportFixtures.FixturePath("ca.pem"),
                Revocation = TransportFixtures.Checker("crl-good.pem"),
            };
            mutate(options);
            ExpectBase(() => new BrokerTlsServer(handler, host, port, options), want);
        }

        ServerError("bad\thost", 0, _ => { }, "host must be a bounded string without control characters");
        ServerError("127.0.0.1", -1, _ => { }, "port is out of range");
        ServerError("127.0.0.1", 70000, _ => { }, "port is out of range");
        ServerError("127.0.0.1", 0, options => options.CertFile = TransportFixtures.FixturePath("missing.pem"), "certfile must name an existing file");
        ServerError("127.0.0.1", 0, options => options.KeyFile = TransportFixtures.FixturePath("missing.pem"), "keyfile must name an existing file");
        ServerError("127.0.0.1", 0, options => options.ClientCaFile = TransportFixtures.FixturePath("missing.pem"), "client_ca_file must name an existing file");
        ServerError("127.0.0.1", 0, options => options.MaxRequestBytes = 0, "max_request_bytes is out of range");
        ServerError("127.0.0.1", 0, options => options.MaxRequestBytes = BrokerTls.MaxRequestBytes + 1L, "max_request_bytes is out of range");
        ServerError("127.0.0.1", 0, options => options.RequestTimeout = 1e30, "request_timeout must not exceed 31536000 seconds");
        ServerError("127.0.0.1", 0, options => options.RequestTimeout = 0.0, "request_timeout must be a positive finite number");
        ServerError("127.0.0.1", 0, options => options.MaxConnections = 0, "max_connections is out of range");
        ServerError("127.0.0.1", 0, options => options.MaxConnections = 129, "max_connections is out of range");
        ServerError("127.0.0.1", 0, options => options.Revocation = null, "TLS server revocation configuration failed");
        ServerError("127.0.0.1", 0, options => options.KeyFile = keys.KeyPath("client.key"), "TLS server configuration failed");

        if (!OperatingSystem.IsWindows())
        {
            using var dir = new Fixtures.TempDirectory();
            var caLink = dir.Join("ca-link.pem");
            File.CreateSymbolicLink(caLink, TransportFixtures.FixturePath("ca.pem"));
            var clientCertLink = dir.Join("client-cert-link.pem");
            File.CreateSymbolicLink(clientCertLink, TransportFixtures.FixturePath("client.pem"));
            var clientKeyLink = dir.Join("client-key-link.pem");
            File.CreateSymbolicLink(clientKeyLink, keys.KeyPath("client.key"));
            var serverCertLink = dir.Join("server-cert-link.pem");
            File.CreateSymbolicLink(serverCertLink, TransportFixtures.FixturePath("server.pem"));
            var serverKeyLink = dir.Join("server-key-link.pem");
            File.CreateSymbolicLink(serverKeyLink, keys.KeyPath("server.key"));

            ClientError("127.0.0.1", 443, options => options.CaFile = caLink, "ca_file must name an existing file");
            ClientError("127.0.0.1", 443, options => options.CertFile = clientCertLink, "certfile must name an existing file");
            ClientError("127.0.0.1", 443, options => options.KeyFile = clientKeyLink, "keyfile must name an existing file");
            ServerError("127.0.0.1", 0, options => options.CertFile = serverCertLink, "certfile must name an existing file");
            ServerError("127.0.0.1", 0, options => options.KeyFile = serverKeyLink, "keyfile must name an existing file");
            ServerError("127.0.0.1", 0, options => options.ClientCaFile = caLink, "client_ca_file must name an existing file");
        }
    }

    [Fact]
    public void MissingCrlFailsConstruction()
    {
        using var keys = new KeyDirectory();
        using var dir = new Fixtures.TempDirectory();
        var caPath = dir.Join("ca.pem");
        File.WriteAllBytes(caPath, TransportFixtures.FixtureBytes("ca.pem"));
        var clientOptions = new BrokerTlsClientOptions
        {
            ServerName = "127.0.0.1",
            CaFile = caPath,
            CertFile = TransportFixtures.FixturePath("client.pem"),
            KeyFile = keys.KeyPath("client.key"),
            Revocation = null,
        };
        ExpectBase(
            () => new BrokerTlsClientTransport("127.0.0.1", 443, clientOptions),
            "TLS client revocation configuration failed");
        var handler = new TestBrokerHandler();
        var serverOptions = new BrokerTlsServerOptions
        {
            CertFile = TransportFixtures.FixturePath("server.pem"),
            KeyFile = keys.KeyPath("server.key"),
            ClientCaFile = caPath,
            Revocation = null,
        };
        ExpectBase(
            () => new BrokerTlsServer(handler, "127.0.0.1", 0, serverOptions),
            "TLS server revocation configuration failed");
    }

    [Fact]
    public void ChannelHelpersAndCommonName()
    {
        var clientPem = TransportFixtures.FixtureBytes("client.pem");
        var clientKey = TransportFixtures.FixtureBytes("client.key");
        TlsChannel.AssertCertKeyMatch(clientPem, clientKey);
        var error = Assert.Throws<TlsChannelException>(
            () => TlsChannel.AssertCertKeyMatch(clientPem, TransportFixtures.FixtureBytes("server.key")));
        Assert.Contains("private key does not match certificate", error.Message);

        var policy = TransportFixtures.Checker("crl-good.pem");
        var config = TransportFixtures.ChannelConfig(1, TransportFixtures.FixturePath("client.key"), timeout: 1.0);
        config.CaFile = TransportFixtures.FixturePath("missing.pem");
        var configError = Assert.Throws<TlsChannelException>(
            () => TlsChannel.Exchange(config, "x"u8.ToArray(), policy));
        Assert.Contains("TLS client configuration failed", configError.Message);

        var cases = new (string Name, string? Want)[]
        {
            ("server.der", "broker.test"),
            ("client.der", "app-a"),
            ("client-wrong-cn.pem", "app-b"),
            ("client-no-cn.pem", null),
            ("client-dup-cn.pem", null),
        };
        foreach (var item in cases)
        {
            var bytes = TransportFixtures.FixtureBytes(item.Name);
            var der = item.Name.EndsWith(".pem", StringComparison.Ordinal)
                ? TlsDer.PemToDer(bytes, "CERTIFICATE")!
                : bytes;
            Assert.Equal(item.Want, TlsChannel.CommonNameFromDer(der));
        }

        Assert.Null(TlsChannel.CommonNameFromDer([1, 2, 3]));
    }

    private sealed class EchoHandler : IBrokerTlsRequestHandler
    {
        public CanonValue? LastRequest { get; private set; }

        public CanonValue HandleRequest(CanonValue request)
        {
            LastRequest = request;
            return CanonValue.Object(
                ("ok", CanonValue.Bool(true)),
                ("error", CanonValue.String(string.Empty)),
                ("payload", request.ObjectValue["payload"]));
        }
    }

    [Fact]
    public void HandlerReceivesCanonicalRequestOverTls()
    {
        using var keys = new KeyDirectory();
        var handler = new EchoHandler();
        using var server = MakeServer(handler, keys);
        server.Start();
        var port = server.Port;
        var transport = MakeTransport(port, keys);
        var request = TransportFixtures.BrokerRequest("app-a", "tls");
        var response = transport.Exchange(request);
        Assert.True(response.ObjectValue["ok"].BoolValue);
        Assert.NotNull(handler.LastRequest);
        Assert.Equal(request, handler.LastRequest);
        Assert.Equal("app-a", response.ObjectValue["payload"].ObjectValue["caller_id"].StringValue);
        Assert.Equal("sign", response.ObjectValue["payload"].ObjectValue["operation"].StringValue);
        server.Stop();
    }

    [Fact]
    public async Task CertificateValidationDoesNotFetchAia()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var connections = 0;
        using var stop = new CancellationTokenSource();
        var accept = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(stop.Token);
                Interlocked.Increment(ref connections);
                await Task.Delay(Timeout.Infinite, stop.Token);
            }
            catch (Exception)
            {
            }
        });

        using var trustedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var trustedRequest = new CertificateRequest("CN=Unrelated Test Root", trustedKey, HashAlgorithmName.SHA256);
        trustedRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        trustedRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var trusted = trustedRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerRequest = new CertificateRequest("CN=Missing Test Issuer", issuerKey, HashAlgorithmName.SHA256);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var issuer = issuerRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=Client With Aia", leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafRequest.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        var aia = new AsnWriter(AsnEncodingRules.DER);
        using (aia.PushSequence())
        {
            using (aia.PushSequence())
            {
                aia.WriteObjectIdentifier("1.3.6.1.5.5.7.48.2");
                aia.WriteCharacterString(
                    UniversalTagNumber.IA5String,
                    $"http://127.0.0.1:{port}/issuer.der",
                    new Asn1Tag(TagClass.ContextSpecific, 6));
            }
        }

        leafRequest.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1", aia.Encode(), false));
        using var signed = leafRequest.Create(
            issuer,
            DateTimeOffset.UtcNow.AddHours(-1),
            DateTimeOffset.UtcNow.AddDays(5),
            [1, 2, 3, 4]);
        using var leaf = X509CertificateLoader.LoadCertificate(signed.Export(X509ContentType.Cert));

        var started = Stopwatch.StartNew();
        var ok = TlsMaterial.Validate(
            leaf,
            new X509Certificate2Collection(trusted),
            clientAuth: true,
            nameMismatch: false);
        started.Stop();

        stop.Cancel();
        listener.Stop();
        await accept.WaitAsync(TimeSpan.FromSeconds(1));

        Assert.False(ok);
        Assert.Equal(0, Volatile.Read(ref connections));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(2), $"chain validation took {started.Elapsed}");
    }
}
