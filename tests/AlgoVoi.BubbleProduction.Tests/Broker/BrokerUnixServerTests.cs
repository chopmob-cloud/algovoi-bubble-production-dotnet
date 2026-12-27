using System.Globalization;
using System.Net.Sockets;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Tests.Transport;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Broker;

public sealed class BrokerUnixServerTests
{
    private const long Now = BrokerFixtures.Now;
    private static readonly string SignAlgorithm = BrokerService.SignAlgorithm;

    private static string Nonce(int value) =>
        string.Concat(Enumerable.Repeat(value.ToString("x2", CultureInfo.InvariantCulture), 32));

    private static CanonValue PayloadObject(
        string callerId,
        string operation,
        string keyId,
        string nonce,
        long createdAt,
        CanonValue body) =>
        CanonValue.Object(
            ("protocol", CanonValue.String(BrokerService.ProtocolId)),
            ("caller_id", CanonValue.String(callerId)),
            ("operation", CanonValue.String(operation)),
            ("key_id", CanonValue.String(keyId)),
            ("algorithm", CanonValue.String(SignAlgorithm)),
            ("nonce", CanonValue.String(nonce)),
            ("created_at", CanonValue.Int(createdAt)),
            ("body", body),
            ("body_digest", CanonValue.String(EraKdf.Sha256Hex(Canon.CanonicalBytes(body)))));

    private static CanonValue NewRequest(
        HybridKeyPair caller,
        string nonce,
        string operation,
        CanonValue body) =>
        ProductionCommon.SignPayload(
            caller,
            PayloadObject("app-a", operation, "key-1", nonce, Now, body),
            0);

    private static CanonValue ResponsePayload(CanonValue statement, HybridKeyPair broker)
    {
        Assert.True(
            ProductionCommon.VerifySignedStatement(statement, broker.Public, 0),
            "broker response signature must verify");
        return statement.ObjectValue["payload"];
    }

    private static byte[] Frame(CanonValue request)
    {
        var payload = Canon.CanonicalBytes(request);
        var frame = new byte[payload.Length + 1];
        payload.CopyTo(frame, 0);
        frame[^1] = 0x0a;
        return frame;
    }

    private static Socket ConnectUnix(string path)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Connect(new UnixDomainSocketEndPoint(path));
        return socket;
    }

    private static void SendAll(Socket socket, byte[] data)
    {
        var offset = 0;
        while (offset < data.Length)
        {
            var sent = socket.Send(data, offset, data.Length - offset, SocketFlags.None);
            if (sent <= 0)
            {
                return;
            }

            offset += sent;
        }
    }

    private static byte[] ReadUntilNewline(Socket socket, int timeoutMs, bool allowReset)
    {
        socket.ReceiveTimeout = timeoutMs;
        var data = new List<byte>();
        var buffer = new byte[4096];
        while (true)
        {
            int count;
            try
            {
                count = socket.Receive(buffer, 0, buffer.Length, SocketFlags.None);
            }
            catch (SocketException error) when (allowReset && error.SocketErrorCode is
                SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.Shutdown)
            {
                break;
            }
            catch (SocketException error) when (error.SocketErrorCode == SocketError.Interrupted)
            {
                continue;
            }

            if (count == 0)
            {
                break;
            }

            for (var index = 0; index < count; index++)
            {
                data.Add(buffer[index]);
            }

            if (data.Contains((byte)0x0a))
            {
                break;
            }
        }

        return data.ToArray();
    }

    private sealed class ServerFixture : IDisposable
    {
        public ServerFixture(long? rateLimit = null)
        {
            Broker = BrokerFixtures.DeterministicKeyPair(1, 2);
            Caller = BrokerFixtures.DeterministicKeyPair(3, 4);
            Signer = BrokerFixtures.DeterministicKeyPair(5, 6);
            var policy = new CallerPolicy(
                "app-a",
                Caller.Public,
                ["health", "public_key", "sign", "ceremony"],
                [SignAlgorithm],
                ["key-1"]);
            Engine = new BrokerEngine(Broker, [policy], new BrokerEngineOptions
            {
                Audit = Audit,
                StatePath = Path.Combine(Temp.Path, "state.json"),
                Signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal)
                {
                    ["key-1"] = new SoftwareSigner("key-1", Signer),
                },
                RateLimit = rateLimit,
                Clock = () => Now,
            });
            SocketPath = Path.Combine(Temp.Path, "broker.sock");
        }

        public Fixtures.TempDirectory Temp { get; } = new();

        public HybridKeyPair Broker { get; }

        public HybridKeyPair Caller { get; }

        public HybridKeyPair Signer { get; }

        public MemoryAuditSink Audit { get; } = new();

        public BrokerEngine Engine { get; }

        public string SocketPath { get; }

        public void Dispose() => Temp.Dispose();
    }

    private static BrokerException ServerOptionError(ServerFixture fixture, BrokerUnixServerOptions options)
    {
        return Assert.Throws<BrokerException>(
            () => new BrokerUnixServer(fixture.Engine, fixture.SocketPath, options));
    }

    private static BrokerClient ClientFor(ServerFixture fixture, IBrokerTransport transport, string nonce) =>
        new(new BrokerClientOptions
        {
            CallerId = "app-a",
            CallerKeypair = fixture.Caller,
            BrokerPublic = fixture.Broker.Public,
            PinnedFingerprint = BrokerService.KeyFingerprint(fixture.Broker.Public),
            Transport = transport,
            Clock = () => Now,
            NonceFactory = () => nonce,
        });

    private static BrokerRequestOptions HealthOptions() => new()
    {
        KeyId = "key-1",
        Body = CanonValue.Object(),
    };

    private static bool SendHealthRaw(ServerFixture fixture, string socketPath, int nonceByte)
    {
        var requestValue = NewRequest(fixture.Caller, Nonce(nonceByte), "health", CanonValue.Object());
        using var socket = ConnectUnix(socketPath);
        socket.ReceiveTimeout = 2000;
        try
        {
            SendAll(socket, Frame(requestValue));
        }
        catch (SocketException)
        {
            return false;
        }

        byte[] data;
        try
        {
            data = ReadUntilNewline(socket, 2000, allowReset: false);
        }
        catch (SocketException)
        {
            return false;
        }

        try
        {
            var response = BrokerClientCodec.DecodeClientResponse(data);
            return ResponsePayload(response, fixture.Broker).ObjectValue["ok"].BoolValue;
        }
        catch (BrokerException)
        {
            return false;
        }
    }

    [Fact]
    public void UnixServerOptionsValidation()
    {
        using var fixture = new ServerFixture();

        var error = ServerOptionError(fixture, new BrokerUnixServerOptions { Mode = 0x1a4 });
        Assert.Equal(BrokerErrorKind.Policy, error.Kind);
        Assert.Equal("mode must permit owner read/write only", error.Message);

        error = ServerOptionError(fixture, new BrokerUnixServerOptions { MaxConnectionSeconds = 0.0 });
        Assert.Equal("max_connection_seconds must be positive", error.Message);

        error = ServerOptionError(fixture, new BrokerUnixServerOptions { MaxConnectionSeconds = 1e30 });
        Assert.Equal("max_connection_seconds must not exceed 31536000 seconds", error.Message);

        error = ServerOptionError(fixture, new BrokerUnixServerOptions { MaxConnections = 0 });
        Assert.Equal("max_connections must be a positive int", error.Message);

        error = ServerOptionError(fixture, new BrokerUnixServerOptions { MaxRequestBytes = 0 });
        Assert.Equal("max_request_bytes is out of range", error.Message);

        error = ServerOptionError(fixture, new BrokerUnixServerOptions { MaxRequestBytes = 65_537 });
        Assert.Equal("max_request_bytes is out of range", error.Message);
    }

    [Fact]
    public void AllowedUidsRefusedWithoutPeerCredentials()
    {
        if (BrokerPlatform.PeerCredentialsSupported())
        {
            return;
        }

        using var fixture = new ServerFixture();
        var error = ServerOptionError(
            fixture,
            new BrokerUnixServerOptions { AllowedUids = new HashSet<long> { 0 } });
        Assert.Equal(BrokerErrorKind.Policy, error.Kind);
        Assert.Equal(BrokerPlatform.SoPeerCredUnavailable, error.Message);
    }

    [Fact]
    public void UnixRoundTripAndLifecycle()
    {
        using var fixture = new ServerFixture();
        using var server = new BrokerUnixServer(fixture.Engine, fixture.SocketPath);
        server.Start();
        if (!OperatingSystem.IsWindows())
        {
            var mode = (int)File.GetUnixFileMode(fixture.SocketPath) & 0x1ff;
            Assert.Equal(0x180, mode);
        }

        var doubleStart = Assert.Throws<BrokerException>(() => server.Start());
        Assert.Equal("broker server already started", doubleStart.Message);

        var transport = new UnixTransport(fixture.SocketPath);
        var client = ClientFor(fixture, transport, Nonce(0x91));
        var response = client.Request("health", HealthOptions());
        Assert.True(response.ObjectValue["ok"].BoolValue);

        server.Stop();
        Assert.False(File.Exists(fixture.SocketPath));
        server.Stop();
    }

    [Fact]
    public void UnixServerRefusesNonSocketAndRemovesStaleSocket()
    {
        using var fixture = new ServerFixture();
        var regular = Path.Combine(fixture.Temp.Path, "regular");
        File.WriteAllText(regular, "x");
        using (var server = new BrokerUnixServer(fixture.Engine, regular))
        {
            var error = Assert.Throws<BrokerException>(() => server.Start());
            Assert.Equal(BrokerErrorKind.Base, error.Kind);
            Assert.Equal("broker socket path exists and is not a socket", error.Message);
        }

        if (!OperatingSystem.IsWindows())
        {
            var stale = Path.Combine(fixture.Temp.Path, "stale.sock");
            using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(stale));
            listener.Listen(1);
            Assert.True(File.Exists(stale));
            // No managed stat owner API without P/Invoke: fail closed on Linux.
            Assert.False(BrokerPlatform.PathOwnedByCurrentUser(stale));
            using var server = new BrokerUnixServer(fixture.Engine, stale);
            var error = Assert.Throws<BrokerException>(() => server.Start());
            Assert.Equal("broker socket path is owned by another account", error.Message);
        }
        else
        {
            var stale = Path.Combine(fixture.Temp.Path, "stale.sock");
            using (var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
            {
                listener.Bind(new UnixDomainSocketEndPoint(stale));
                listener.Listen(1);
            }

            if (File.Exists(stale))
            {
                using var server = new BrokerUnixServer(fixture.Engine, stale);
                Assert.True(BrokerPlatform.PathOwnedByCurrentUser(stale));
                server.Start();
                server.Stop();
                Assert.False(File.Exists(stale));
            }
        }
    }

    [Fact]
    public void UnixSocketSurvivesAbortingAndHalfClosingClients()
    {
        using var fixture = new ServerFixture();
        using var server = new BrokerUnixServer(fixture.Engine, fixture.SocketPath);
        server.Start();

        var abortRequest = NewRequest(fixture.Caller, Nonce(0x93), "health", CanonValue.Object());
        using (var aborted = ConnectUnix(fixture.SocketPath))
        {
            SendAll(aborted, Frame(abortRequest));
        }

        using (var halfClosing = ConnectUnix(fixture.SocketPath))
        {
            SendAll(halfClosing, "{}"u8.ToArray());
            halfClosing.Shutdown(SocketShutdown.Send);
        }

        var transport = new UnixTransport(fixture.SocketPath);
        var client = ClientFor(fixture, transport, Nonce(0x94));
        var signBody = CanonValue.Object(("message_hex", CanonValue.String("0102")));
        var response = client.Request("sign", new BrokerRequestOptions
        {
            KeyId = "key-1",
            Body = signBody,
        });
        Assert.True(response.ObjectValue["ok"].BoolValue);
        server.Stop();
    }

    [Fact]
    public void UnixSocketClosesAnsweredConnections()
    {
        using var fixture = new ServerFixture(rateLimit: 100);
        var options = new BrokerUnixServerOptions
        {
            MaxConnections = 2,
            MaxConnectionSeconds = 5.0,
        };
        using var server = new BrokerUnixServer(fixture.Engine, fixture.SocketPath, options);
        server.Start();
        var held = new List<Socket>();
        try
        {
            for (var index = 1; index <= 10; index++)
            {
                var requestValue = NewRequest(fixture.Caller, Nonce(index), "health", CanonValue.Object());
                var connection = ConnectUnix(fixture.SocketPath);
                connection.ReceiveTimeout = 4000;
                SendAll(connection, Frame(requestValue));
                var data = ReadUntilNewline(connection, 4000, allowReset: false);
                var response = BrokerClientCodec.DecodeClientResponse(data);
                var payload = ResponsePayload(response, fixture.Broker);
                Assert.True(payload.ObjectValue["ok"].BoolValue, $"response {index} was refused");
                held.Add(connection);
            }
        }
        finally
        {
            foreach (var connection in held)
            {
                connection.Dispose();
            }
        }

        server.Stop();
    }

    [Fact]
    public void UnixSocketEnforcesConnectionCapConcurrently()
    {
        using var fixture = new ServerFixture(rateLimit: 100);
        var options = new BrokerUnixServerOptions
        {
            MaxConnections = 2,
            MaxConnectionSeconds = 5.0,
        };
        using var server = new BrokerUnixServer(fixture.Engine, fixture.SocketPath, options);
        server.Start();

        // Hold both slots with idle connections and wait for the server's
        // tracked connection count to reach the cap.
        var held = new List<Socket>();
        for (var index = 0; index < 2; index++)
        {
            var connection = ConnectUnix(fixture.SocketPath);
            connection.ReceiveTimeout = 2000;
            held.Add(connection);
        }

        var acceptDeadline = DateTime.UtcNow.AddSeconds(2);
        while (server.ActiveConnections < 2 && DateTime.UtcNow < acceptDeadline)
        {
            Thread.Sleep(5);
        }

        Assert.Equal(2, server.ActiveConnections);

        // A third concurrent connection must be refused without consuming a
        // slot: the server shuts it down without answering the request.
        var requestValue = NewRequest(fixture.Caller, Nonce(0x81), "health", CanonValue.Object());
        using (var third = ConnectUnix(fixture.SocketPath))
        {
            third.ReceiveTimeout = 2000;
            try
            {
                SendAll(third, Frame(requestValue));
            }
            catch (SocketException)
            {
                // Refused before the request could be written.
            }

            var responseData = ReadUntilNewline(third, 2000, allowReset: true);
            Assert.True(
                responseData.Length == 0,
                "third connection was served past the cap");
        }

        var refusedDeadline = DateTime.UtcNow.AddSeconds(2);
        while (server.ActiveConnections > 2 && DateTime.UtcNow < refusedDeadline)
        {
            Thread.Sleep(5);
        }

        Assert.Equal(2, server.ActiveConnections);

        // Releasing one held slot restores capacity.
        held[0].Dispose();
        held.RemoveAt(0);
        var releaseDeadline = DateTime.UtcNow.AddSeconds(2);
        while (server.ActiveConnections > 1 && DateTime.UtcNow < releaseDeadline)
        {
            Thread.Sleep(5);
        }

        Assert.Equal(1, server.ActiveConnections);
        Assert.True(
            SendHealthRaw(fixture, fixture.SocketPath, 0x90),
            "connection slot was not released after close");

        foreach (var connection in held)
        {
            connection.Dispose();
        }

        server.Stop();
    }

    [Fact]
    public void LinuxPeerCredentialsGateAllowedUids()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var fixture = new ServerFixture();
        var uid = BrokerPlatform.CurrentUid();
        Assert.NotNull(uid);

        // The peer's own UID is admitted when allowlisted.
        var allowedSocket = Path.Combine(fixture.Temp.Path, "gated-allowed.sock");
        using (var allowedServer = new BrokerUnixServer(
            fixture.Engine,
            allowedSocket,
            new BrokerUnixServerOptions { AllowedUids = new HashSet<long> { uid!.Value } }))
        {
            allowedServer.Start();
            var allowedClient = ClientFor(fixture, new UnixTransport(allowedSocket), Nonce(0x95));
            var response = allowedClient.Request("health", HealthOptions());
            Assert.True(response.ObjectValue["ok"].BoolValue);
            allowedServer.Stop();
            Assert.False(File.Exists(allowedSocket));
        }

        var socketPath = Path.Combine(fixture.Temp.Path, "gated.sock");
        using var server = new BrokerUnixServer(
            fixture.Engine,
            socketPath,
            new BrokerUnixServerOptions { AllowedUids = new HashSet<long> { uid.Value + 1 } });
        server.Start();
        var client = ClientFor(fixture, new UnixTransport(socketPath), Nonce(0x92));
        var error = Assert.Throws<BrokerException>(() => client.Request("health", HealthOptions()));
        Assert.Equal(BrokerErrorKind.Client, error.Kind);
        Assert.Contains("broker transport failed", error.Message);
        server.Stop();
    }
}

[Collection("tls-transport")]
public sealed class BrokerTlsRoundTripTests
{
    [Fact]
    public void EngineRoundTripOverTls()
    {
        using var temp = new Fixtures.TempDirectory();
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var signer = BrokerFixtures.DeterministicKeyPair(5, 6);
        var audit = new MemoryAuditSink();
        var policy = new CallerPolicy(
            "app-a",
            caller.Public,
            ["health", "public_key", "sign", "ceremony"],
            [BrokerService.SignAlgorithm],
            ["key-1"]);
        var engine = new BrokerEngine(broker, [policy], new BrokerEngineOptions
        {
            Audit = audit,
            StatePath = Path.Combine(temp.Path, "state.json"),
            Signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal)
            {
                ["key-1"] = new SoftwareSigner("key-1", signer),
            },
            Clock = () => BrokerFixtures.Now,
        });

        using var keys = new KeyDirectory();
        var serverOptions = new BrokerTlsServerOptions
        {
            CertFile = TransportFixtures.FixturePath("server.pem"),
            KeyFile = keys.KeyPath("server.key"),
            ClientCaFile = TransportFixtures.FixturePath("ca.pem"),
            Revocation = TransportFixtures.Checker("crl-good.pem"),
        };
        using var server = new BrokerTlsServer(engine, "127.0.0.1", 0, serverOptions);
        server.Start();
        var port = server.Port;

        var clientOptions = new BrokerTlsClientOptions
        {
            ServerName = "127.0.0.1",
            CaFile = TransportFixtures.FixturePath("ca.pem"),
            CertFile = TransportFixtures.FixturePath("client.pem"),
            KeyFile = keys.KeyPath("client.key"),
            Revocation = TransportFixtures.Checker("crl-good.pem"),
        };
        var transport = new BrokerTlsClientTransport("127.0.0.1", port, clientOptions);

        // The engine itself is the TLS request handler; a direct exchange
        // returns the broker's signed statement.
        var request = ProductionCommon.SignPayload(
            caller,
            CanonValue.Object(
                ("protocol", CanonValue.String(BrokerService.ProtocolId)),
                ("caller_id", CanonValue.String("app-a")),
                ("operation", CanonValue.String("health")),
                ("key_id", CanonValue.String("key-1")),
                ("algorithm", CanonValue.String(BrokerService.SignAlgorithm)),
                ("nonce", CanonValue.String(new string('a', 64))),
                ("created_at", CanonValue.Int(BrokerFixtures.Now)),
                ("body", CanonValue.Object()),
                ("body_digest", CanonValue.String(EraKdf.Sha256Hex(Canon.CanonicalBytes(CanonValue.Object()))))),
            0);
        var directStatement = transport.Exchange(request);
        var directPayload = directStatement.ObjectValue["payload"];
        Assert.True(
            ProductionCommon.VerifySignedStatement(directStatement, broker.Public, 0),
            "broker TLS response signature must verify");
        Assert.True(directPayload.ObjectValue["ok"].BoolValue);
        Assert.Equal("ok", directPayload.ObjectValue["result"].ObjectValue["status"].StringValue);

        // A pinned BrokerClient drives the full validate/verify path over TLS.
        var client = new BrokerClient(new BrokerClientOptions
        {
            CallerId = "app-a",
            CallerKeypair = caller,
            BrokerPublic = broker.Public,
            PinnedFingerprint = BrokerService.KeyFingerprint(broker.Public),
            Transport = transport,
            Clock = () => BrokerFixtures.Now,
            NonceFactory = () => new string('b', 64),
        });
        var signResponse = client.Request("sign", new BrokerRequestOptions
        {
            KeyId = "key-1",
            Body = CanonValue.Object(("message_hex", CanonValue.String("0102"))),
        });
        Assert.True(signResponse.ObjectValue["ok"].BoolValue);
        var statement = signResponse.ObjectValue["result"].ObjectValue["statement"];
        Assert.True(ProductionCommon.VerifySignedStatement(statement, signer.Public, 0));

        server.Stop();
    }
}
