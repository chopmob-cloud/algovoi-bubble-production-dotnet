using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Tests.Transport;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Services.WitnessFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class WitnessTransportTests
{
    [Fact]
    public void WitnessTransportRoundTrip()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var client = MakeClient(running.Port, keys, running.Public);
        Assert.Null(client.Checkpoint("broker-audit"));
        var receipt = client.Anchor("broker-audit", 1, D1);
        Assert.Equal(D1, receipt.ObjectValue["digest"].StringValue);
        Assert.True(Witness.VerifyReceiptObject(receipt, running.Public));
        var head = client.Checkpoint("broker-audit");
        Assert.NotNull(head);
        Assert.Equal(1, head!.ObjectValue["sequence"].IntValue);
        Assert.Equal(D1, head.ObjectValue["digest"].StringValue);
        var store = NewWitness(dir.Path);
        var stored = store.Head("broker-audit");
        Assert.NotNull(stored);
        Assert.Equal(receipt, stored!.ObjectValue["receipt"]);
        var named = MakeClient(running.Port, keys, running.Public, options =>
            options.ServerName = "broker.test");
        var namedHead = named.Checkpoint("broker-audit");
        Assert.NotNull(namedHead);
        Assert.Equal(1, namedHead!.ObjectValue["sequence"].IntValue);
    }

    [Fact]
    public void WitnessTransportClientAsAuditAnchor()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var client = MakeClient(running.Port, keys, running.Public);
        var auditKeypair = HybridKeyPair.Generate();
        var audit = new AuditLog(
            Path.Combine(dir.Path, "audit.jsonl"),
            auditKeypair,
            new AuditLogOptions
            {
                Anchor = (streamId, sequence, digest) => client.Anchor(streamId, sequence, digest),
                AnchorPublic = running.Public,
                Clock = () => 1_700_000_000L,
            });
        audit.Append(new AuditEntry
        {
            RecordType = "sign",
            Caller = "app-a",
            Operation = "health",
            KeyId = "k1",
            Algorithm = "bubble-production-hybrid-v1",
            RequestDigest = Repeat("ab", 32),
            Outcome = "authorized",
            MessageDigest = string.Empty,
        });
        var records = audit.Verify();
        Assert.Single(records);
        var store = NewWitness(dir.Path);
        var head = store.Head("broker-audit");
        Assert.NotNull(head);
        Assert.Equal(1, head!.ObjectValue["sequence"].IntValue);
    }

    [Fact]
    public void WitnessTransportServerRefusesPlaintext()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var payload = CanonicalBytes(BaseRequest("anchor"));
        using var tcp = new TcpClient();
        tcp.Connect(IPAddress.Loopback, running.Port);
        var stream = tcp.GetStream();
        try
        {
            stream.Write(payload, 0, payload.Length);
            stream.WriteByte(0x0a);
            stream.Flush();
        }
        catch (IOException)
        {
            // The server may close the connection before the plaintext write
            // finishes; the reset is part of the refusal (mirrors Rust `let _`).
        }

        stream.ReadTimeout = 3000;
        var answer = new List<byte>();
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

            answer.AddRange(buffer.AsSpan(0, count).ToArray());
        }

        Assert.True(
            answer.Count == 0 || answer[0] == 0x15,
            $"plaintext answer {Bytes.BytesToHex(answer.ToArray())}");
        var store = NewWitness(dir.Path);
        Assert.Null(store.Head("broker-audit"));
    }

    [Fact]
    public void WitnessTransportServerRequiresTrustedClientCert()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var payload = CanonicalBytes(BaseRequest("anchor"));
        var noCert = RawTlsAttempt(
            running.Port,
            payload,
            keys,
            new RawTlsOptions { NoCert = true });
        Assert.Empty(noCert);
        var untrusted = RawTlsAttempt(
            running.Port,
            payload,
            keys,
            new RawTlsOptions
            {
                CertName = "wrong-client.pem",
                KeyName = "wrong-client.key",
            });
        Assert.Empty(untrusted);
        var store = NewWitness(dir.Path);
        Assert.Null(store.Head("broker-audit"));
    }

    [Fact]
    public void WitnessTransportServerAllowlistAndCallerMismatch()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var request = WithField(BaseRequest("anchor"), "caller_id", CanonValue.String("app-b"));
        var payload = CanonicalBytes(request);
        var answer = RawTlsAttempt(
            running.Port,
            payload,
            keys,
            new RawTlsOptions
            {
                CertName = "client-wrong-cn.pem",
                KeyName = "client-wrong-cn.key",
            });
        Assert.Empty(answer);
        running.Stop();
        using var second = StartServer(dir.Path, keys, options =>
        {
            options.AllowedCallers = new List<string> { "app-a", "app-b" };
            options.StreamGrants = new Dictionary<string, List<string>>(StringComparer.Ordinal)
            {
                ["app-a"] = new List<string> { "broker-audit" },
                ["app-b"] = new List<string> { "broker-audit" },
            };
        });
        var client = MakeClient(second.Port, keys, second.Public, options =>
            options.CallerId = "app-b");
        var error = Assert.Throws<WitnessClientException>(
            () => client.Checkpoint("broker-audit"));
        Assert.Contains("witness TLS transport failed", error.Message);
    }

    [Fact]
    public void WitnessTransportServerRefusesMalformedRequests()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var payloads = new List<byte[]>
        {
            Encoding.ASCII.GetBytes("not json"),
            CanonicalBytes(CanonValue.Array()),
            CanonicalBytes(WithField(BaseRequest("anchor"), "schema", CanonValue.String("wrong"))),
            CanonicalBytes(BaseRequest("bogus")),
            CanonicalBytes(WithField(BaseRequest("anchor"), "sequence", CanonValue.Int(0))),
            CanonicalBytes(WithField(BaseRequest("anchor"), "sequence", CanonValue.Bool(true))),
            CanonicalBytes(WithField(BaseRequest("anchor"), "digest", CanonValue.String("zz"))),
            CanonicalBytes(WithField(BaseRequest("anchor"), "extra", CanonValue.Int(1))),
            CanonicalBytes(CanonValue.Object(
                ("schema", CanonValue.String(WitnessClient.WitnessRpcSchema)),
                ("operation", CanonValue.String("checkpoint")),
                ("caller_id", CanonValue.String("app-a")))),
            Encoding.ASCII.GetBytes("{" + new string(' ', 5000)),
        };
        foreach (var payload in payloads)
        {
            var answer = RawTlsAttempt(running.Port, payload, keys);
            Assert.Empty(answer);
        }

        running.Stop();
        using var small = StartServer(dir.Path, keys, options => options.MaxRequestBytes = 64);
        var longStream = "stream-" + new string('a', 40);
        var request = WithField(BaseRequest("anchor"), "stream_id", CanonValue.String(longStream));
        var oversized = CanonicalBytes(request);
        Assert.True(oversized.Length > 64);
        var oversizedAnswer = RawTlsAttempt(
            small.Port,
            oversized,
            keys,
            new RawTlsOptions { Terminate = true });
        Assert.Empty(oversizedAnswer);
        var store = NewWitness(dir.Path);
        Assert.Null(store.Head(longStream));
    }

    [Fact]
    public void WitnessTransportRejectsBadClientCertificates()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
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
            var client = MakeClient(running.Port, keys, running.Public, options =>
            {
                options.CertFile = FixturePath(pair.Cert);
                options.KeyFile = keys.KeyPath(pair.Key);
            });
            Assert.Throws<WitnessClientException>(
                () => client.Anchor("broker-audit", 1, D1));
        }

        var store = NewWitness(dir.Path);
        Assert.Null(store.Head("broker-audit"));
    }

    [Fact]
    public void WitnessTransportClientRejectsSubstitutedKeyAndUnboundReceipts()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        var store = NewWitness(dir.Path);
        var receipt1 = store.Anchor("broker-audit", 1, D1);
        var receipt2 = store.Anchor("broker-audit", 2, D2);
        var receiptOther = store.Anchor("other-stream", 1, D1);

        var port = OneShotServer(ResponseForReceipt(receipt2), keys);
        var client = MakeClient(port, keys, store.Public);
        var error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness receipt does not bind request", error.Message);

        port = OneShotServer(ResponseForReceipt(receipt1), keys);
        client = MakeClient(port, keys, store.Public);
        error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D2));
        Assert.Contains("witness receipt does not bind request", error.Message);

        port = OneShotServer(ResponseForReceipt(receiptOther), keys);
        client = MakeClient(port, keys, store.Public);
        error = Assert.Throws<WitnessClientException>(
            () => client.Checkpoint("broker-audit"));
        Assert.Contains("witness receipt does not bind request", error.Message);

        port = OneShotServer(ResponseForReceipt(receipt1), keys);
        var substituted = HybridKeyPair.Generate();
        client = MakeClient(port, keys, substituted.Public);
        error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness receipt is invalid", error.Message);
    }

    [Fact]
    public void WitnessTransportClientRejectsBadReplyShapes()
    {
        using var keys = new KeyDirectory();
        var anchorPublic = WitnessKeypair().Public;
        var schema = WitnessClient.WitnessRpcSchema;
        var cases = new (byte[] Body, string Want)[]
        {
            ([], "witness returned no response"),
            (Encoding.ASCII.GetBytes("not json"), "witness response is not JSON"),
            (Encoding.ASCII.GetBytes("[1,2]"), "witness response is not an object"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"wrong\",\"ok\":true,\"receipt\":null}}"),
                "witness response schema is invalid"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"{schema}\",\"ok\":\"yes\",\"receipt\":null}}"),
                "witness response outcome is invalid"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"{schema}\",\"ok\":true,\"receipt\":null,\"extra\":1}}"),
                "witness response has an unexpected shape"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"{schema}\",\"ok\":true,\"receipt\":5}}"),
                "witness receipt is not an object"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"{schema}\",\"ok\":false,\"error\":\"x\",\"extra\":1}}"),
                "witness response has an unexpected shape"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"{schema}\",\"ok\":false,\"error\":\"\"}}"),
                "witness error is invalid"),
            (Encoding.ASCII.GetBytes($"{{\"schema\":\"{schema}\",\"ok\":false,\"error\":\"no\"}}"),
                "witness refused request"),
            (Encoding.ASCII.GetBytes(new string('[', 2000)), "witness response is not JSON"),
            (Encoding.ASCII.GetBytes(new string('a', 32769)), "witness response is too large"),
        };
        foreach (var item in cases)
        {
            var port = OneShotServer(item.Body, keys);
            var client = MakeClient(port, keys, anchorPublic);
            var error = Assert.Throws<WitnessClientException>(
                () => client.Anchor("broker-audit", 1, D1));
            Assert.True(
                error.Message.Contains(item.Want, StringComparison.Ordinal),
                $"expected {item.Want}, got {error.Message}");
        }

        Assert.Throws<WitnessClientException>(
            () => WitnessClient.DecodeWitnessResponse([]));
    }

    [Fact]
    public void WitnessTransportServerRefusesRollbackGapConflict()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var client = MakeClient(running.Port, keys, running.Public);
        var receipt = client.Anchor("broker-audit", 1, D1);
        Assert.Equal(1, receipt.ObjectValue["sequence"].IntValue);
        var error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 3, D2));
        Assert.Contains("witness refused request", error.Message);
        error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D2));
        Assert.Contains("witness refused request", error.Message);
        var second = client.Anchor("broker-audit", 2, D2);
        Assert.Equal(2, second.ObjectValue["sequence"].IntValue);
    }

    [Fact]
    public void WitnessTransportServerPersistsAcrossRestart()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        var first = StartServer(dir.Path, keys);
        var publicKey = first.Public;
        MakeClient(first.Port, keys, publicKey).Anchor("broker-audit", 1, D1);
        first.Stop();
        first.Dispose();
        using var second = StartServer(dir.Path, keys);
        var client = MakeClient(second.Port, keys, publicKey);
        var head = client.Checkpoint("broker-audit");
        Assert.NotNull(head);
        Assert.Equal(1, head!.ObjectValue["sequence"].IntValue);
        Assert.Equal(D1, head.ObjectValue["digest"].StringValue);
        var receipt = client.Anchor("broker-audit", 2, D2);
        Assert.Equal(2, receipt.ObjectValue["sequence"].IntValue);
        second.Stop();
        var store = NewWitness(dir.Path);
        var stored = store.Head("broker-audit");
        Assert.NotNull(stored);
        Assert.Equal(2, stored!.ObjectValue["sequence"].IntValue);
    }

    [Fact]
    public void WitnessTransportDeadlines()
    {
        using var keys = new KeyDirectory();
        var anchorPublic = WitnessKeypair().Public;
        var port = OneShotServer(
            [],
            keys,
            new OneShotOptions { Silent = true });
        var client = MakeClient(port, keys, anchorPublic, options => options.Timeout = 0.6);
        var started = Stopwatch.StartNew();
        var error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", error.Message);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5));

        using var dir = new Fixtures.TempDirectory();
        using var running = StartServer(dir.Path, keys, options => options.RequestTimeout = 0.5);
        started = Stopwatch.StartNew();
        var answer = RawTlsAttempt(
            running.Port,
            Encoding.ASCII.GetBytes("x"),
            keys,
            new RawTlsOptions
            {
                Terminate = true,
                TimeoutMs = 5000,
            });
        Assert.Empty(answer);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(4));
        var trickleStart = Stopwatch.StartNew();
        var trickled = RawTlsAttempt(
            running.Port,
            Encoding.ASCII.GetBytes("x"),
            keys,
            new RawTlsOptions
            {
                Terminate = true,
                TrickleMs = 50,
                TimeoutMs = 2500,
            });
        Assert.Empty(trickled);
        Assert.True(trickleStart.Elapsed < TimeSpan.FromMilliseconds(1500));
    }

    [Fact]
    public void WitnessTransportClientRejectsTls12AndBadServerCerts()
    {
        using var keys = new KeyDirectory();
        var anchorPublic = WitnessKeypair().Public;
        var port = OneShotServer(
            [],
            keys,
            new OneShotOptions { Tls12Only = true });
        var error = Assert.Throws<WitnessClientException>(
            () => MakeClient(port, keys, anchorPublic).Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", error.Message);
        foreach (var pair in new[]
        {
            ("server-wrong-san.pem", "server-wrong-san.key"),
            ("server-wrong-eku.pem", "server-wrong-eku.key"),
            ("server-expired.pem", "server-expired.key"),
        })
        {
            port = OneShotServer(
                [],
                keys,
                new OneShotOptions
                {
                    CertFile = pair.Item1,
                    KeyFile = pair.Item2,
                });
            error = Assert.Throws<WitnessClientException>(
                () => MakeClient(port, keys, anchorPublic).Anchor("broker-audit", 1, D1));
            Assert.Contains("witness TLS transport failed", error.Message);
        }
    }

    [Fact]
    public void WitnessTransportHostileConfiguration()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        var storage = NewWitness(dir.Path);
        var publicKey = storage.Public;
        void ClientError(
            string host,
            int port,
            Action<WitnessClientOptions> mutate,
            string want)
        {
            var options = ClientOptions(keys, publicKey);
            mutate(options);
            var error = Assert.Throws<WitnessClientException>(
                () => new WitnessClient(host, port, options));
            Assert.True(
                error.Message.Contains(want, StringComparison.Ordinal),
                $"expected {want}, got {error.Message}");
        }

        ClientError("", 443, _ => { }, "host must be a bounded string without control characters");
        ClientError("bad\thost", 443, _ => { }, "host must be a bounded string without control characters");
        ClientError(" padded", 443, _ => { }, "host must be a bounded string without control characters");
        ClientError(
            new string('a', 256),
            443,
            _ => { },
            "host must be a bounded string without control characters");
        ClientError("127.0.0.1", 0, _ => { }, "port is out of range");
        ClientError("127.0.0.1", 70000, _ => { }, "port is out of range");
        ClientError(
            "127.0.0.1",
            443,
            options => options.ServerName = " bad",
            "server_name must be a bounded string");
        ClientError(
            "127.0.0.1",
            443,
            options => options.CaFile = FixturePath("missing.pem"),
            "ca_file must name an existing file");
        ClientError(
            "127.0.0.1",
            443,
            options => options.CertFile = FixturePath("missing.pem"),
            "certfile must name an existing file");
        ClientError(
            "127.0.0.1",
            443,
            options => options.KeyFile = FixturePath("missing.pem"),
            "keyfile must name an existing file");
        ClientError(
            "127.0.0.1",
            443,
            options => options.CallerId = "bad caller",
            "caller_id must be a bounded token");
        ClientError(
            "127.0.0.1",
            443,
            options => options.Timeout = 0.0,
            "timeout must be a positive finite number");
        ClientError(
            "127.0.0.1",
            443,
            options => options.Timeout = 1e30,
            "timeout must not exceed 31536000 seconds");
        ClientError(
            "127.0.0.1",
            443,
            options => options.Timeout = double.PositiveInfinity,
            "timeout must be a positive finite number");
        ClientError(
            "127.0.0.1",
            443,
            options => options.Revocation = null,
            "witness TLS client revocation configuration failed");
        ClientError(
            "127.0.0.1",
            443,
            options => options.KeyFile = keys.KeyPath("server.key"),
            "witness TLS client configuration failed");

        void ServerError(
            string host,
            int port,
            Action<WitnessTlsServerOptions> mutate,
            string want)
        {
            var options = ServerOptions(keys);
            mutate(options);
            var error = Assert.Throws<WitnessServiceException>(
                () => new WitnessTlsServer(NewWitness(dir.Path), host, port, options));
            Assert.True(
                error.Message.Contains(want, StringComparison.Ordinal),
                $"expected {want}, got {error.Message}");
        }

        ServerError("bad\thost", 0, _ => { }, "host must be a bounded string");
        ServerError("127.0.0.1", -1, _ => { }, "port is out of range");
        ServerError("127.0.0.1", 70000, _ => { }, "port is out of range");
        ServerError(
            "127.0.0.1",
            0,
            options => options.CertFile = FixturePath("missing.pem"),
            "certfile must name an existing file");
        ServerError(
            "127.0.0.1",
            0,
            options => options.KeyFile = FixturePath("missing.pem"),
            "keyfile must name an existing file");
        ServerError(
            "127.0.0.1",
            0,
            options => options.ClientCaFile = FixturePath("missing.pem"),
            "client_ca_file must name an existing file");
        ServerError(
            "127.0.0.1",
            0,
            options => options.AllowedCallers = new List<string>(),
            "allowed_callers must not be empty");
        ServerError(
            "127.0.0.1",
            0,
            options => options.AllowedCallers = new List<string> { "bad caller" },
            "allowed_callers must be a bounded token");
        ServerError(
            "127.0.0.1",
            0,
            options => options.StreamGrants = new Dictionary<string, List<string>>(StringComparer.Ordinal)
            {
                ["unknown"] = new List<string> { "x" },
            },
            "stream_grants caller is not allowed");
        ServerError(
            "127.0.0.1",
            0,
            options => options.StreamGrants = new Dictionary<string, List<string>>(StringComparer.Ordinal)
            {
                ["app-a"] = new List<string> { "bad stream" },
            },
            "stream_grants must be a bounded token");
        ServerError(
            "127.0.0.1",
            0,
            options => options.MaxRequestBytes = 0,
            "max_request_bytes is out of range");
        ServerError(
            "127.0.0.1",
            0,
            options => options.MaxRequestBytes = 4097,
            "max_request_bytes is out of range");
        ServerError(
            "127.0.0.1",
            0,
            options => options.RequestTimeout = 0.0,
            "request_timeout must be a positive finite number");
        ServerError(
            "127.0.0.1",
            0,
            options => options.RequestTimeout = 1e30,
            "request_timeout must not exceed 31536000 seconds");
        ServerError(
            "127.0.0.1",
            0,
            options => options.MaxConnections = 0,
            "max_connections is out of range");
        ServerError(
            "127.0.0.1",
            0,
            options => options.MaxConnections = 129,
            "max_connections is out of range");
        ServerError(
            "127.0.0.1",
            0,
            options => options.Revocation = null,
            "witness TLS server revocation configuration failed");
        ServerError(
            "127.0.0.1",
            0,
            options => options.KeyFile = keys.KeyPath("client.key"),
            "witness TLS server configuration failed");

        if (!OperatingSystem.IsWindows())
        {
            // Unix-only assertions: private-key directory permission checks and
            // symlink refusal are no-ops on Windows, matching the Rust
            // #[cfg(unix)] guard in witness_transport_hostile_configuration.
            var looseKey = Path.Combine(dir.Path, "loose-server.key");
            File.WriteAllBytes(looseKey, FixtureBytes("server.key"));
            File.SetUnixFileMode(
                looseKey,
                UnixFileMode.UserRead | UnixFileMode.UserWrite
                | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            ServerError(
                "127.0.0.1",
                0,
                options => options.KeyFile = looseKey,
                "keyfile must be owner-only");
            ClientError(
                "127.0.0.1",
                443,
                options => options.KeyFile = looseKey,
                "keyfile must be owner-only");
            var link = Path.Combine(dir.Path, "client-key-link.pem");
            File.CreateSymbolicLink(link, FixturePath("client.key"));
            ClientError(
                "127.0.0.1",
                443,
                options => options.KeyFile = link,
                "keyfile must name an existing file");

            var caLink = Path.Combine(dir.Path, "ca-link.pem");
            File.CreateSymbolicLink(caLink, FixturePath("ca.pem"));
            var serverCertLink = Path.Combine(dir.Path, "server-cert-link.pem");
            File.CreateSymbolicLink(serverCertLink, FixturePath("server.pem"));
            var serverKeyLink = Path.Combine(dir.Path, "server-key-link.pem");
            File.CreateSymbolicLink(serverKeyLink, FixturePath("server.key"));
            ServerError(
                "127.0.0.1",
                0,
                options => options.CertFile = serverCertLink,
                "certfile must name an existing file");
            ServerError(
                "127.0.0.1",
                0,
                options => options.KeyFile = serverKeyLink,
                "keyfile must name an existing file");
            ServerError(
                "127.0.0.1",
                0,
                options => options.ClientCaFile = caLink,
                "client_ca_file must name an existing file");
        }
    }

    [Fact]
    public void WitnessTransportSlotReleaseAndRefusedSlots()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using (var running = StartServer(dir.Path, keys, options =>
        {
            options.MaxConnections = 1;
            // A healthy request must not race the server-side request
            // deadline under a busy or cold-start parallel test run.
            options.RequestTimeout = 15.0;
        }))
        {
            var ok = RawTlsAttempt(
                running.Port,
                CanonicalBytes(BaseRequest("anchor")),
                keys,
                new RawTlsOptions { TimeoutMs = 20000 });
            Assert.NotEmpty(ok);
            var bad = RawTlsAttempt(
                running.Port,
                Encoding.ASCII.GetBytes("not json"),
                keys,
                new RawTlsOptions { TimeoutMs = 3000 });
            Assert.Empty(bad);
            var client = MakeClient(running.Port, keys, running.Public);
            var receipt = client.Anchor("broker-audit", 2, D1);
            Assert.Equal(2, receipt.ObjectValue["sequence"].IntValue);
            running.Stop();
        }

        using (var idleDir = new Fixtures.TempDirectory())
        using (var idleServer = StartServer(idleDir.Path, keys, options =>
        {
            options.MaxConnections = 1;
            options.RequestTimeout = 1.0;
        }))
        {
            var idle = RawTlsAttempt(
                idleServer.Port,
                Encoding.ASCII.GetBytes("x"),
                keys,
                new RawTlsOptions
                {
                    Terminate = true,
                    TimeoutMs = 5000,
                });
            Assert.Empty(idle);
            idleServer.Stop();
        }

        using var dir2 = new Fixtures.TempDirectory();
        using var limited = StartServer(dir2.Path, keys, options =>
        {
            options.MaxConnections = 1;
            // Long idle deadline so the refused connections can only be closed
            // by the connection cap, not by the request idle timeout.
            options.RequestTimeout = 15.0;
        });
        using var first = new TcpClient();
        first.Connect(IPAddress.Loopback, limited.Port);
        var slotDeadline = Stopwatch.StartNew();
        while (limited.Server.ActiveConnections != 1)
        {
            Assert.True(
                slotDeadline.Elapsed < TimeSpan.FromSeconds(5),
                "first connection did not take the only slot");
            Thread.Sleep(5);
        }

        bool ClosedQuickly()
        {
            using var conn = new TcpClient();
            try
            {
                conn.Connect(IPAddress.Loopback, limited.Port);
            }
            catch (Exception)
            {
                return false;
            }

            var stream = conn.GetStream();
            var buffer = new byte[1];
            var task = stream.ReadAsync(buffer.AsMemory(0, 1)).AsTask();
            try
            {
                // A loaded accept loop needs time to refuse; the 15 s request
                // idle timeout is still far above this window, so a missing cap
                // leaves the read pending and fails the assertion.
                if (!task.Wait(4000))
                {
                    return false;
                }
            }
            catch (AggregateException ex) when (ex.InnerException is IOException or SocketException)
            {
                return true;
            }

            return task.IsCompletedSuccessfully && task.Result == 0;
        }

        Assert.True(ClosedQuickly(), "second connection was not closed");
        Assert.True(ClosedQuickly(), "third connection was not closed");
        first.Dispose();
        limited.Stop();
    }

    [Fact]
    public void WitnessTransportServerStopIdempotentAndTls13()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        var witness = NewWitness(dir.Path);
        var server = new WitnessTlsServer(witness, "127.0.0.1", 0, ServerOptions(keys));
        try
        {
            var error = Assert.Throws<WitnessServiceException>(() => { _ = server.Port; });
            Assert.Contains("witness TLS server is not started", error.Message);
            server.Start();
            var port = server.Port;
            Assert.True(port > 0);
            var started = Assert.Throws<WitnessServiceException>(() => server.Start());
            Assert.Contains("witness TLS server already started", started.Message);

            var tls12 = RawHandshake(port, "client.pem", "client.key", keys, SslProtocols.Tls12);
            Assert.Null(tls12);

            for (var attempt = 0; attempt < 2; attempt++)
            {
                var protocol = RawHandshake(
                    port,
                    "client.pem",
                    "client.key",
                    keys,
                    SslProtocols.Tls13);
                Assert.True(protocol == SslProtocols.Tls13, $"handshake {attempt}");
                // Parity note: .NET SslStream exposes no handshake-kind or
                // session-resumption state, so the Rust
                // handshake_kind() != Resumed assertion cannot be observed
                // here without unsafe/P/Invoke. The server sets
                // AllowTlsResume = false to disable TLS 1.3 tickets.
            }

            server.Stop();
            server.Stop();
            var stopped = Assert.Throws<WitnessServiceException>(() => { _ = server.Port; });
            Assert.Contains("witness TLS server is not started", stopped.Message);
            server.Start();
            Assert.True(server.Port > 0);
            server.Stop();
        }
        finally
        {
            server.Dispose();
        }
    }

    [Fact]
    public void WitnessTransportPerCallerStreamGrants()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys, options =>
            options.StreamGrants = new Dictionary<string, List<string>>(StringComparer.Ordinal)
            {
                ["app-a"] = new List<string> { "other-stream" },
            });
        var client = MakeClient(running.Port, keys, running.Public);
        var error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness refused request", error.Message);
        error = Assert.Throws<WitnessClientException>(
            () => client.Checkpoint("broker-audit"));
        Assert.Contains("witness refused request", error.Message);
        var receipt = client.Anchor("other-stream", 1, D1);
        Assert.Equal(1, receipt.ObjectValue["sequence"].IntValue);
    }

    [Fact]
    public void WitnessTransportDecodeRejectsDuplicateAndOversized()
    {
        var schema = WitnessClient.WitnessRpcSchema;
        var duplicate = Encoding.ASCII.GetBytes(
            $"{{\"schema\":\"{schema}\",\"schema\":\"{schema}\",\"ok\":true,\"receipt\":null}}");
        Assert.Throws<WitnessClientException>(
            () => WitnessClient.DecodeWitnessResponse(duplicate));
        var oversized = Encoding.ASCII.GetBytes(
            $"{{\"schema\":\"{schema}\",\"ok\":true,\"receipt\":null}}{new string(' ', 40000)}");
        var error = Assert.Throws<WitnessClientException>(
            () => WitnessClient.DecodeWitnessResponse(oversized));
        Assert.Contains("witness response is too large", error.Message);
    }

    private static string Repeat(string text, int count) =>
        string.Concat(Enumerable.Repeat(text, count));
}
