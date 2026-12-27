using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Transport;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Transport;

[Collection("tls-transport")]
public sealed class TlsRevocationTests
{
    private const string RsaCaHex = "308201f730820160a003020102021473e22be2253713b8d967f54b0aa2cfec7b71b236300d06092a864886f70d01010b050030163114301206035504030c0b5253412054657374204341301e170d3236313232353232353835325a170d3336313232323232353835325a30163114301206035504030c0b525341205465737420434130819f300d06092a864886f70d010101050003818d0030818902818100f262ebb7c36d952bf3467d60e8ee071de205d7395449ae8f49d39a79f8783cc2f4c2ff7c9ee69980b4f0c8f0fc6862a01284ecfc3855067947a593d7a7e2d4517aefe6d109c5e30d67f4f2f0d12e7c601ea02109e596b283bafc1d6b37d9d5a67508c09520c31183106dbb88ccd473d5eeb8ea1b49341a7da29941e8187536af0203010001a3423040300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e041604147d900a73a08c1f6db44b0132a6d0f60a9017c8b5300d06092a864886f70d01010b050003818100383fceea7efa5a9db94321e7936970b73cd6c8c01e875795f780f8f6a033ce246ef094867ed91a9c7a115528f6a805607622454a90e72fe54508ae1d26d94e8739d1ad3e46f56b80156c923650f3f76e1952785d68366deffba893871f866a63f6f15d1b658954e1841ff86db415a2ca6af02f867245abb7a622d6c87a49a92f";
    private const string RsaLeafHex = "308202123082017ba00302010202021000300d06092a864886f70d01010b050030163114301206035504030c0b5253412054657374204341301e170d3236313232353232353835325a170d3336313232323232353835325a30133111300f06035504030c087273612d7065657230819f300d06092a864886f70d010101050003818d0030818902818100ad5d4e4879b8822aba0430f03ed455c85e435882aedfca548c59d6d7c0639c15570fb85db58dbe841daf14672347ad2557de88b4b82cfabf57485122427fc8e2146c7432a280e1550f6e8c1dbdb157a0591a48aa163a656a6a39e1c38a5183c4bbf5fd5107586d9d1631f355370f9b2ba4f7bc2c8b5e3ed12eed392d455208070203010001a372307030090603551d1304023000300e0603551d0f0101ff04040302078030130603551d25040c300a06082b06010505070302301d0603551d0e04160414acb184c8f5b752be218b5e402507282fa621f671301f0603551d230418301680147d900a73a08c1f6db44b0132a6d0f60a9017c8b5300d06092a864886f70d01010b0500038181006d1242d4cbc201540ae981f51888045fb9eb1736bd0837f6b11b5db38a499c371cc00b48bcdc0a73162906a124e7e2a22b8e472ebe7151b98486a640ca3161955b5460be35dec59ab25420f36a8ae8a76c3cd1fd674fa3814cf4b9a8687ba24866a720e1c0790a5967e05312c89c888eed0006afd9dcdf5f11df696fa0d61640";
    private const string RsaCrlHex = "30820129308193020101300d06092a864886f70d01010b050030163114301206035504030c0b5253412054657374204341170d3236313232353232353835395a180f32313236313230313232353835395a3015301302021000170d3236313232353232353835325aa030302e301f0603551d230418301680147d900a73a08c1f6db44b0132a6d0f60a9017c8b5300b0603551d14040402021001300d06092a864886f70d01010b05000381810080fb82f9907f39e41fcc54d890f673d37c94410d7ae8a16acbac5654a1ff2a10e31648be710d113f9ae799035eddd6725fa10a1acc0bab5bc5430c036d26cddf4f3627b1965c5d956d9c68b0b2ff407564d4c5efc6c78f0e91a8cf3283a8829d6d74b07997898e8c3039facca569f588b16d7b5dabb4743edece4ac686090cb6";

    private static void ExpectRevExact(Action call, string want)
    {
        var error = Assert.Throws<TlsRevocationException>(call);
        Assert.Equal(want, error.Message);
    }

    private static void ExpectRevContains(Action call, string want)
    {
        var error = Assert.Throws<TlsRevocationException>(call);
        Assert.Contains(want, error.Message);
    }

    private static void ExpectConstruction(Func<TlsRevocationPolicy> call, string want)
    {
        var error = Assert.Throws<TlsRevocationException>(call);
        Assert.Contains(want, error.Message);
    }

    private static LoopbackHttpServer OcspServer(byte[] body, int status) =>
        new(_ => LoopbackHttpServer.HttpBody(status, body));

    private static LoopbackHttpServer RawServer(byte[] response) => new(_ => response);

    [Fact]
    public void PolicyConstructionRefusesBadConfiguration()
    {
        using var dir = new Fixtures.TempDirectory();
        var missing = dir.Join("nope.pem");
        var junk = dir.Join("junk.pem");
        File.WriteAllText(junk, "not a certificate");
        var crl = TransportFixtures.FixturePath("crl-good.pem");
        TlsRevocationPolicyInit Base() => new()
        {
            CrlFile = crl,
            IssuerCertFile = TransportFixtures.FixturePath("ca.pem"),
            OcspUrl = null,
            OcspTimeout = null,
            MaxOcspResponseBytes = null,
            Clock = TransportFixtures.FixedClock(),
        };
        void Check(Action<TlsRevocationPolicyInit> mutate, string want)
        {
            var init = Base();
            mutate(init);
            ExpectConstruction(() => new TlsRevocationPolicy(init), want);
        }

        Check(i => i.CrlFile = missing, "crl_file must name an existing file");
        Check(i => i.CrlFile = dir.Path, "crl_file must name an existing file");
        Check(i => i.CrlFile = string.Empty, "crl_file must name an existing file");
        Check(i => i.IssuerCertFile = missing, "issuer_cert_file must name an existing file");
        Check(i => i.IssuerCertFile = junk, "issuer certificate file is invalid");
        Check(i => i.IssuerCertFile = TransportFixtures.FixturePath("server.key"), "issuer certificate file is invalid");
        foreach (var url in new[]
        {
            "ftp://x",
            "http://",
            "http://h/a b",
            "http://h:99999/ocsp",
            "http://:80/ocsp",
            "https://[::1/ocsp",
        })
        {
            var captured = url;
            Check(i => i.OcspUrl = captured, "bounded HTTP(S) URL");
        }

        Check(i => i.OcspUrl = "http://user:pw@127.0.0.1/x", "must not contain credentials");
        Check(i => i.OcspTimeout = 0.0, "positive finite number");
        Check(i => i.OcspTimeout = -1.0, "positive finite number");
        Check(i => i.OcspTimeout = double.NaN, "positive finite number");
        Check(i => i.OcspTimeout = 1e30, "ocsp_timeout must not exceed 31536000 seconds");
        Check(i => i.MaxOcspResponseBytes = 0, "out of range");
        Check(i => i.MaxOcspResponseBytes = TlsDer.MaxOcspResponseBytes + 1, "out of range");
    }

    [Fact]
    public void IssuerFilesAcceptDerAndPemBundles()
    {
        var derPolicy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = TransportFixtures.FixturePath("crl-good.pem"),
            IssuerCertFile = TransportFixtures.FixturePath("ca.der"),
            Clock = TransportFixtures.FixedClock(),
        });
        derPolicy.CheckPeerCertificateDer(TransportFixtures.FixtureBytes("server.der"), null);

        using var dir = new Fixtures.TempDirectory();
        var bundle = dir.Join("bundle.pem");
        var combined = TlsDer.Concat(
            TransportFixtures.FixtureBytes("rogue-ca.pem"),
            TransportFixtures.FixtureBytes("ca.pem"));
        File.WriteAllBytes(bundle, combined);
        var bundlePolicy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = TransportFixtures.FixturePath("crl-good.pem"),
            IssuerCertFile = bundle,
            Clock = TransportFixtures.FixedClock(),
        });
        bundlePolicy.CheckPeerCertificateDer(TransportFixtures.FixtureBytes("server.der"), null);
    }

    [Fact]
    public void ForCaFileReadsSiblingCrl()
    {
        using var dir = new Fixtures.TempDirectory();
        var caCopy = dir.Join("ca.pem");
        File.WriteAllBytes(caCopy, TransportFixtures.FixtureBytes("ca.pem"));
        var options = new TlsRevocationPolicyOptions { Clock = TransportFixtures.FixedClock() };
        var error = Assert.Throws<TlsRevocationException>(() => TlsRevocationPolicy.ForCaFile(caCopy, options));
        Assert.Contains("crl_file must name an existing file", error.Message);
        File.WriteAllBytes(caCopy + ".crl", TransportFixtures.FixtureBytes("crl-good.pem"));
        var policy = TlsRevocationPolicy.ForCaFile(caCopy, options);
        policy.CheckPeerCertificateDer(TransportFixtures.FixtureBytes("server.der"), null);
        var missing = dir.Join("missing.pem");
        var missingError = Assert.Throws<TlsRevocationException>(
            () => TlsRevocationPolicy.ForCaFile(missing, new TlsRevocationPolicyOptions()));
        Assert.Contains("ca_file must name an existing file", missingError.Message);
    }

    [Fact]
    public void CertificateInputValidation()
    {
        var policy = TransportFixtures.MakePolicy("crl-good.pem");
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer([], null),
            "peer certificate is missing or too large");
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer(new byte[TlsDer.MaxCertBytes + 1], null),
            "peer certificate is missing or too large");
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer([1, 2, 3, 4], null),
            "peer certificate is malformed");
        var server = TransportFixtures.FixtureBytes("server.der");
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer(server, 0.0),
            "revocation deadline must be positive and finite");
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer(server, double.NaN),
            "revocation deadline must be positive and finite");
        ExpectRevExact(
            () => policy.CheckPeerCertificate([], TimeSpan.FromSeconds(2)),
            "peer certificate is missing or too large");
    }

    [Fact]
    public void GoodCrlAndRevokedCertificate()
    {
        var server = TransportFixtures.FixtureBytes("server.der");
        TransportFixtures.MakePolicy("crl-good.pem").CheckPeerCertificateDer(server, null);
        ExpectRevExact(
            () => TransportFixtures.MakePolicy("crl-revoked.pem").CheckPeerCertificateDer(server, null),
            "peer certificate is revoked");
        TransportFixtures.MakePolicy("crl-revoked.pem")
            .CheckPeerCertificateDer(TransportFixtures.FixtureBytes("client.der"), null);
    }

    [Fact]
    public void CrlFreshnessIssuerAndSignature()
    {
        var server = TransportFixtures.FixtureBytes("server.der");
        var cases = new (string Crl, string Want)[]
        {
            ("crl-stale.pem", "CRL is stale"),
            ("crl-future.pem", "CRL is not yet valid"),
            ("crl-wrong-issuer.pem", "CRL issuer does not match peer certificate"),
            ("crl-bad-sig.pem", "CRL signature or issuer is invalid"),
        };
        foreach (var item in cases)
        {
            ExpectRevExact(
                () => TransportFixtures.MakePolicy(item.Crl).CheckPeerCertificateDer(server, null),
                item.Want);
        }
    }

    [Fact]
    public void CrlFileAndIssuerFailures()
    {
        var server = TransportFixtures.FixtureBytes("server.der");
        using var dir = new Fixtures.TempDirectory();

        TlsRevocationPolicy InitWithCrl(string crlPath, string? issuer = null) => new(new TlsRevocationPolicyInit
        {
            CrlFile = crlPath,
            IssuerCertFile = issuer ?? TransportFixtures.FixturePath("ca.pem"),
            Clock = TransportFixtures.FixedClock(),
        });

        var garbage = dir.Join("garbage.pem");
        File.WriteAllText(garbage, "definitely not a CRL");
        ExpectRevExact(
            () => InitWithCrl(garbage).CheckPeerCertificateDer(server, null),
            "CRL is malformed");

        var empty = dir.Join("empty.crl");
        File.WriteAllBytes(empty, []);
        ExpectRevExact(
            () => InitWithCrl(empty).CheckPeerCertificateDer(server, null),
            "CRL file is missing or unreadable");

        var oversized = dir.Join("oversized.crl");
        File.WriteAllBytes(oversized, new byte[TlsDer.MaxCrlBytes + 1]);
        ExpectRevExact(
            () => InitWithCrl(oversized).CheckPeerCertificateDer(server, null),
            "CRL file is missing or unreadable");

        var rotating = dir.Join("missing-after-construct.crl");
        File.WriteAllBytes(rotating, TransportFixtures.FixtureBytes("crl-good.pem"));
        var rotatingPolicy = InitWithCrl(rotating);
        File.Delete(rotating);
        ExpectRevExact(
            () => rotatingPolicy.CheckPeerCertificateDer(server, null),
            "CRL file is missing or unreadable");

        var wrongIssuer = InitWithCrl(TransportFixtures.FixturePath("crl-good.pem"), TransportFixtures.FixturePath("rogue-ca.pem"));
        ExpectRevExact(
            () => wrongIssuer.CheckPeerCertificateDer(server, null),
            "no trusted issuer for peer certificate");

        var badClock = TransportFixtures.PolicyWith("crl-good.pem", init => init.Clock = () => null);
        ExpectRevExact(
            () => badClock.CheckPeerCertificateDer(server, null),
            "clock returned a non-datetime value");
    }

    [Fact]
    public void CrlReloadsOnRotation()
    {
        using var dir = new Fixtures.TempDirectory();
        var crlPath = dir.Join("rotating.crl");
        File.WriteAllBytes(crlPath, TransportFixtures.FixtureBytes("crl-good.pem"));
        var policy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = crlPath,
            IssuerCertFile = TransportFixtures.FixturePath("ca.pem"),
            Clock = TransportFixtures.FixedClock(),
        });
        var server = TransportFixtures.FixtureBytes("server.der");
        policy.CheckPeerCertificateDer(server, null);
        File.WriteAllBytes(crlPath, TransportFixtures.FixtureBytes("crl-revoked.pem"));
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer(server, null),
            "peer certificate is revoked");
    }

    [Fact]
    public void OcspRequestMatchesReferenceBytes()
    {
        var ca = TlsDer.ParseCertificate(TransportFixtures.FixtureBytes("ca.der"));
        var server = TlsDer.ParseCertificate(TransportFixtures.FixtureBytes("server.der"));
        var request = TlsRevocationPolicy.BuildOcspRequest(server, ca);
        Assert.Equal(TransportFixtures.ManifestOcspRequestHex(), Bytes.BytesToHex(request));
    }

    [Fact]
    public void GoodOcspResponsePasses()
    {
        using var server = OcspServer(TransportFixtures.FixtureBytes("ocsp-good.der"), 200);
        var policy = TransportFixtures.PolicyWith("crl-good.pem", init => init.OcspUrl = server.Url);
        var der = TransportFixtures.FixtureBytes("server.der");
        policy.CheckPeerCertificateDer(der, null);
        policy.CheckPeerCertificateDer(der, 2.0);
        policy.CheckPeerCertificate(der, TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void OcspStatusResponsesEnforced()
    {
        var cases = new (string Fixture, string Want)[]
        {
            ("ocsp-revoked.der", "peer certificate is revoked"),
            ("ocsp-unknown.der", "OCSP certificate status is unknown"),
            ("ocsp-stale.der", "OCSP response is stale"),
            ("ocsp-future.der", "OCSP response is not yet valid"),
            ("ocsp-wrong-serial.der", "OCSP response serial does not match"),
            ("ocsp-bad-sig.der", "OCSP responder signature is invalid"),
            ("ocsp-unsuccessful.der", "OCSP response is not successful"),
        };
        var der = TransportFixtures.FixtureBytes("server.der");
        foreach (var item in cases)
        {
            using var server = OcspServer(TransportFixtures.FixtureBytes(item.Fixture), 200);
            var policy = TransportFixtures.PolicyWith("crl-good.pem", init => init.OcspUrl = server.Url);
            ExpectRevExact(() => policy.CheckPeerCertificateDer(der, null), item.Want);
        }
    }

    [Fact]
    public void OcspHttpFailuresRefused()
    {
        var serverDer = TransportFixtures.FixtureBytes("server.der");
        void Check(string url, Action<TlsRevocationPolicyInit> mutate, string want)
        {
            var init = TransportFixtures.BaseInit("crl-good.pem");
            init.OcspUrl = url;
            init.OcspTimeout = 10.0;
            mutate(init);
            var policy = new TlsRevocationPolicy(init);
            ExpectRevContains(() => policy.CheckPeerCertificateDer(serverDer, null), want);
        }

        using (var malformed = OcspServer(Encoding.ASCII.GetBytes("not der"), 200))
        {
            Check(malformed.Url, _ => { }, "OCSP response is malformed");
        }

        using (var failure = OcspServer(TransportFixtures.FixtureBytes("ocsp-good.der"), 500))
        {
            Check(failure.Url, _ => { }, "OCSP HTTP status is not 200");
        }

        using (var empty = OcspServer([], 200))
        {
            Check(empty.Url, _ => { }, "OCSP response is empty or too large");
        }

        using (var good = OcspServer(TransportFixtures.FixtureBytes("ocsp-good.der"), 200))
        {
            Check(good.Url, init => init.MaxOcspResponseBytes = 16, "OCSP response is empty or too large");
        }

        using (var truncated = RawServer(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n")))
        {
            Check(truncated.Url, _ => { }, "OCSP HTTP response is malformed");
        }

        var closed = new TcpListener(IPAddress.Loopback, 0);
        closed.Start();
        var closedPort = ((IPEndPoint)closed.LocalEndpoint).Port;
        closed.Stop();
        Check($"http://127.0.0.1:{closedPort}/ocsp", _ => { }, "OCSP request failed");

        var huge = Enumerable.Repeat((byte)'a', 20_000).ToArray();
        using (var hugeServer = OcspServer(huge, 200))
        {
            var error = Assert.Throws<TlsRevocationException>(
                () => TlsRevocationPolicy.HttpPostOcsp(hugeServer.Url, [1, 2, 3], 2.0, 16));
            Assert.Equal("OCSP HTTP response is too large", error.Message);
        }
    }

    [Fact]
    public void OcspHttpChunkedAndHostHeader()
    {
        var body = TransportFixtures.FixtureBytes("ocsp-good.der");
        var chunked = Encoding.ASCII.GetBytes($"{body.Length:x}\r\n");
        var chunkedBody = TlsDer.Concat(chunked, body, Encoding.ASCII.GetBytes("\r\n0\r\n\r\n"));
        var response = TlsDer.Concat(
            Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"),
            chunkedBody);
        using (var server = RawServer(response))
        {
            var raw = TlsRevocationPolicy.HttpPostOcsp(server.Url, [1, 2, 3], 2.0, 16_384);
            Assert.Equal(body, raw);
        }

        string? gotHost = null;
        using (var server = new LoopbackHttpServer(request =>
        {
            var head = Encoding.UTF8.GetString(request);
            foreach (var line in head.Split("\r\n"))
            {
                var colon = line.IndexOf(':');
                if (colon < 0)
                {
                    continue;
                }

                if (string.Equals(line[..colon].Trim(), "host", StringComparison.OrdinalIgnoreCase))
                {
                    gotHost = line[(colon + 1)..].Trim();
                }
            }

            return LoopbackHttpServer.HttpBody(200, [0x01]);
        }))
        {
            var raw = TlsRevocationPolicy.HttpPostOcsp(server.Url, [1, 2, 3], 2.0, 16_384);
            Assert.Equal([0x01], raw);
            Assert.Equal(server.AddressString, gotHost);
        }
    }

    [Fact]
    public void OcspIpv6LiteralUrls()
    {
        var body = TransportFixtures.FixtureBytes("ocsp-good.der");
        TcpListener listener;
        try
        {
            listener = new TcpListener(IPAddress.IPv6Loopback, 0);
            listener.Start();
        }
        catch (SocketException)
        {
            // IPv6 loopback unavailable on this host; the reference test skips.
            return;
        }

        var address = (IPEndPoint)listener.LocalEndpoint;
        var serverThread = new Thread(() =>
        {
            try
            {
                using var stream = listener.AcceptTcpClient().GetStream();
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
                    if (TlsDer.FindSubslice(request.ToArray(), Encoding.ASCII.GetBytes("\r\n\r\n"), 0) >= 0)
                    {
                        break;
                    }
                }

                var response = LoopbackHttpServer.HttpBody(200, body);
                stream.Write(response, 0, response.Length);
                stream.Flush();
            }
            catch (Exception)
            {
            }
        })
        {
            IsBackground = true,
        };
        serverThread.Start();
        try
        {
            var url = $"http://{address}/ocsp";
            var raw = TlsRevocationPolicy.HttpPostOcsp(url, [1, 2, 3], 2.0, 16_384);
            Assert.Equal(body, raw);
        }
        finally
        {
            listener.Stop();
            serverThread.Join(TimeSpan.FromSeconds(3));
        }
    }

    [Fact]
    public void OcspFailureNeverFallsBackToGoodCrl()
    {
        var der = TransportFixtures.FixtureBytes("server.der");
        using (var server = OcspServer(TransportFixtures.FixtureBytes("ocsp-revoked.der"), 200))
        {
            var policy = TransportFixtures.PolicyWith("crl-good.pem", init => init.OcspUrl = server.Url);
            ExpectRevExact(() => policy.CheckPeerCertificateDer(der, null), "peer certificate is revoked");
        }

        using (var malformed = OcspServer(Encoding.ASCII.GetBytes("not der"), 200))
        {
            var policy = TransportFixtures.PolicyWith("crl-good.pem", init => init.OcspUrl = malformed.Url);
            ExpectRevContains(() => policy.CheckPeerCertificateDer(der, null), "OCSP response is malformed");
        }
    }

    [Fact]
    public void OcspTimeoutCoversStalledTlsHandshake()
    {
        using var stalled = new StalledTcpServer();
        var started = System.Diagnostics.Stopwatch.StartNew();
        var error = Assert.Throws<TlsRevocationException>(
            () => TlsRevocationPolicy.HttpPostOcsp(stalled.Url("https"), [1, 2, 3], 0.3, 16_384));
        Assert.Contains("OCSP request failed", error.Message);
        var elapsed = started.Elapsed;
        Assert.True(elapsed >= TimeSpan.FromMilliseconds(200), $"too fast: {elapsed}");
        Assert.True(elapsed < TimeSpan.FromMilliseconds(1500), $"too slow: {elapsed}");
    }

    [Fact]
    public void OcspTimeoutCoversTricklingTlsHandshake()
    {
        using var trickle = new TrickleTcpServer();
        var started = System.Diagnostics.Stopwatch.StartNew();
        var error = Assert.Throws<TlsRevocationException>(
            () => TlsRevocationPolicy.HttpPostOcsp($"https://{trickle.Address}/ocsp", [1, 2, 3], 0.6, 16_384));
        Assert.Contains("OCSP request failed", error.Message);
        var elapsed = started.Elapsed;
        Assert.True(elapsed >= TimeSpan.FromMilliseconds(450), $"too fast: {elapsed}");
        Assert.True(elapsed < TimeSpan.FromMilliseconds(800), $"trickle extended past deadline: {elapsed}");
    }

    [Fact]
    public void OcspBudgetHonoursCallerDeadline()
    {
        using var stalled = new StalledTcpServer();
        var policy = TransportFixtures.PolicyWith("crl-good.pem", init =>
        {
            init.OcspUrl = stalled.Url("http");
            init.OcspTimeout = 5.0;
        });
        var der = TransportFixtures.FixtureBytes("server.der");
        var started = System.Diagnostics.Stopwatch.StartNew();
        var error = Assert.Throws<TlsRevocationException>(
            () => policy.CheckPeerCertificateDer(der, 0.3));
        Assert.Contains("OCSP request failed", error.Message);
        var elapsed = started.Elapsed;
        Assert.True(elapsed >= TimeSpan.FromMilliseconds(150), $"too fast: {elapsed}");
        Assert.True(elapsed < TimeSpan.FromMilliseconds(1500), $"too slow: {elapsed}");

        started.Restart();
        var traitError = Assert.Throws<TlsRevocationException>(
            () => policy.CheckPeerCertificate(der, TimeSpan.FromMilliseconds(300)));
        Assert.Contains("OCSP request failed", traitError.Message);
        elapsed = started.Elapsed;
        Assert.True(elapsed >= TimeSpan.FromMilliseconds(150), $"too fast: {elapsed}");
        Assert.True(elapsed < TimeSpan.FromMilliseconds(1500), $"too slow: {elapsed}");
    }

    [Fact]
    public void OcspTimeoutCoversTricklingPostHandshakeRecord()
    {
        var certPem = TransportFixtures.FixtureBytes("server.pem");
        var keyPem = TransportFixtures.FixtureBytes("server.key");
        var serverCertificate = TlsMaterialAccess.LoadServerCertificate(certPem, keyPem);
        var roots = TlsMaterialAccess.LoadRoots(TransportFixtures.FixtureBytes("ca.pem"));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var stop = new ManualResetEventSlim(false);
        TrickleAfterHandshakeStream? trickle = null;
        var serverThread = new Thread(() =>
        {
            try
            {
                using var tcp = listener.AcceptTcpClient();
                trickle = new TrickleAfterHandshakeStream(tcp.GetStream(), stop);
                using var ssl = new SslStream(trickle, leaveInnerStreamOpen: false);
                ssl.AuthenticateAsServer(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(serverCertificate, null, offline: true),
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                });
                var buffer = new byte[4096];
                var request = new List<byte>();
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

                    request.AddRange(buffer.AsSpan(0, count).ToArray());
                    if (TlsDer.FindSubslice(request.ToArray(), Encoding.ASCII.GetBytes("\r\n\r\n"), 0) >= 0)
                    {
                        break;
                    }
                }

                trickle.Trickling = true;
                try
                {
                    var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    ssl.Write(response, 0, response.Length);
                    ssl.Flush();
                    stop.Wait(2000);
                }
                catch (Exception)
                {
                }
            }
            catch (Exception)
            {
            }
        })
        {
            IsBackground = true,
        };
        serverThread.Start();

        TlsRevocationException? captured = null;
        var started = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            TlsRevocationPolicy.HttpPostOcspWithConfig($"https://127.0.0.1:{port}/ocsp", [1, 2, 3], 2.0, 16_384, roots);
        }
        catch (TlsRevocationException ex)
        {
            captured = ex;
        }

        var elapsed = started.Elapsed;
        stop.Set();
        listener.Stop();
        serverThread.Join(TimeSpan.FromSeconds(3));
        TlsMaterialAccess.Release(serverCertificate);
        serverCertificate.Dispose();
        foreach (X509Certificate2 root in roots)
        {
            root.Dispose();
        }

        Assert.NotNull(captured);
        Assert.NotNull(trickle);
        Assert.True(trickle!.Trickled, "post-handshake trickle path was not reached");
        Assert.True(elapsed >= TimeSpan.FromMilliseconds(800), $"deadline fired too early: {elapsed}");
        Assert.True(elapsed < TimeSpan.FromMilliseconds(3500), $"post-handshake trickle extended past deadline: {elapsed}");
    }

    private sealed class TrickleAfterHandshakeStream : Stream
    {
        private readonly Stream _inner;
        private readonly ManualResetEventSlim _stop;

        public TrickleAfterHandshakeStream(Stream inner, ManualResetEventSlim stop)
        {
            _inner = inner;
            _stop = stop;
        }

        public bool Trickling { get; set; }

        public bool Trickled { get; private set; }

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => _inner.CanWrite;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => _inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (!Trickling)
            {
                _inner.Write(buffer, offset, count);
                return;
            }

            Trickled = true;
            for (var index = 0; index < count; index++)
            {
                _inner.Write(buffer, offset + index, 1);
                _inner.Flush();
                if (index >= 2 && _stop.Wait(50))
                {
                    throw new IOException("stopped");
                }

                if (index >= 20)
                {
                    while (!_stop.Wait(50))
                    {
                    }

                    throw new IOException("stopped");
                }
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private static byte[] Ed25519Spki(byte[] publicKey) => TlsDer.EncodeSequence(
        TlsDer.EncodeSequence(TlsDer.EncodeOid("1.3.101.112")),
        TlsDer.EncodeBitString(publicKey, 0));

    private static byte[] Ed25519Name(string commonName)
    {
        var atv = TlsDer.EncodeSequence(
            TlsDer.EncodeOid("2.5.4.3"),
            TlsDer.EncodeTlv(0x0c, Encoding.ASCII.GetBytes(commonName)));
        return TlsDer.EncodeSequence(TlsDer.EncodeTlv(0x31, atv));
    }

    private static byte[] Ed25519Sign(Ed25519PrivateKeyParameters key, byte[] data)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, key);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    private static byte[] Ed25519Certificate(
        long serial,
        byte[] issuer,
        byte[] subject,
        byte[] spki,
        Ed25519PrivateKeyParameters key)
    {
        var sigAlg = TlsDer.EncodeSequence(TlsDer.EncodeOid("1.3.101.112"));
        var validity = TlsDer.EncodeSequence(
            TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes("20260101000000Z")),
            TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes("20360101000000Z")));
        var tbs = TlsDer.EncodeSequence(
            TlsDer.EncodeInteger(new BigInteger(serial)),
            sigAlg,
            issuer,
            validity,
            subject,
            spki);
        var signature = Ed25519Sign(key, tbs);
        return TlsDer.EncodeSequence(tbs, sigAlg, TlsDer.EncodeBitString(signature, 0));
    }

    private static byte[] Ed25519Crl(
        byte[] caSubject,
        Ed25519PrivateKeyParameters key,
        string? nextUpdate,
        long? revokedSerial,
        bool corruptSignature)
    {
        var sigAlg = TlsDer.EncodeSequence(TlsDer.EncodeOid("1.3.101.112"));
        var fields = new List<byte[]>
        {
            TlsDer.EncodeInteger(BigInteger.One),
            sigAlg,
            caSubject,
            TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes("20261123120000Z")),
        };
        if (nextUpdate is not null)
        {
            fields.Add(TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes(nextUpdate)));
        }

        if (revokedSerial is { } serial)
        {
            var entry = TlsDer.EncodeSequence(
                TlsDer.EncodeInteger(new BigInteger(serial)),
                TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes("20261123120000Z")));
            fields.Add(TlsDer.EncodeSequence(entry));
        }

        var tbs = TlsDer.EncodeSequence(fields.ToArray());
        var signature = Ed25519Sign(key, tbs);
        if (corruptSignature)
        {
            signature[0] ^= 0xff;
        }

        return TlsDer.EncodeSequence(tbs, sigAlg, TlsDer.EncodeBitString(signature, 0));
    }

    private static string WriteTemp(Fixtures.TempDirectory dir, string name, byte[] bytes)
    {
        var path = dir.Join(name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    [Fact]
    public void Ed25519SignedGeneratedCrlAndMissingNextUpdate()
    {
        var caKey = new Ed25519PrivateKeyParameters(Enumerable.Repeat((byte)7, 32).ToArray(), 0);
        var caPublic = caKey.GeneratePublicKey().GetEncoded();
        var caSpki = Ed25519Spki(caPublic);
        var caSubject = Ed25519Name("Ed Test CA");
        var caCert = Ed25519Certificate(1, caSubject, caSubject, caSpki, caKey);
        var leafSubject = Ed25519Name("ed-peer");
        var leafCert = Ed25519Certificate(7, caSubject, leafSubject, caSpki, caKey);
        using var dir = new Fixtures.TempDirectory();
        var issuerPath = WriteTemp(dir, "ed-ca.der", caCert);
        Func<DateTimeOffset?> clock = TransportFixtures.ClockAt(1_795_435_200);

        var goodCrl = WriteTemp(dir, "ed-good.crl", Ed25519Crl(caSubject, caKey, "20261130120000Z", null, false));
        var policy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = goodCrl,
            IssuerCertFile = issuerPath,
            Clock = clock,
        });
        policy.CheckPeerCertificateDer(leafCert, null);

        var revokedCrl = WriteTemp(dir, "ed-revoked.crl", Ed25519Crl(caSubject, caKey, "20261130120000Z", 7, false));
        var revokedPolicy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = revokedCrl,
            IssuerCertFile = issuerPath,
            Clock = clock,
        });
        ExpectRevExact(
            () => revokedPolicy.CheckPeerCertificateDer(leafCert, null),
            "peer certificate is revoked");

        var noNextCrl = WriteTemp(dir, "ed-no-next.crl", Ed25519Crl(caSubject, caKey, null, null, false));
        var noNextPolicy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = noNextCrl,
            IssuerCertFile = issuerPath,
            Clock = clock,
        });
        ExpectRevExact(
            () => noNextPolicy.CheckPeerCertificateDer(leafCert, null),
            "CRL has no next-update time");

        var badSigCrl = WriteTemp(dir, "ed-bad-sig.crl", Ed25519Crl(caSubject, caKey, "20261130120000Z", null, true));
        var badSigPolicy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = badSigCrl,
            IssuerCertFile = issuerPath,
            Clock = clock,
        });
        ExpectRevExact(
            () => badSigPolicy.CheckPeerCertificateDer(leafCert, null),
            "CRL signature or issuer is invalid");

        var parsedCa = TlsDer.ParseCertificate(caCert);
        Assert.Equal(TlsPublicKeyKind.Ed25519, parsedCa.PublicKey.Kind);
    }

    [Fact]
    public void RsaSignedCrlVerifiesAndReportsRevocation()
    {
        var ca = Bytes.MustHexToBytes(RsaCaHex);
        var leaf = Bytes.MustHexToBytes(RsaLeafHex);
        var crl = Bytes.MustHexToBytes(RsaCrlHex);
        using var dir = new Fixtures.TempDirectory();
        var issuerPath = WriteTemp(dir, "rsa-ca.der", ca);
        var crlPath = WriteTemp(dir, "rsa.crl", crl);
        var policy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = crlPath,
            IssuerCertFile = issuerPath,
            Clock = TransportFixtures.ClockAt(1_798_241_400),
        });
        ExpectRevExact(
            () => policy.CheckPeerCertificateDer(leaf, null),
            "peer certificate is revoked");
    }

    private static byte[] Ed25519OcspResponse(
        Ed25519PrivateKeyParameters key,
        long serial,
        string? nextUpdate)
    {
        var hashAlg = TlsDer.EncodeSequence(
            TlsDer.EncodeOid("2.16.840.1.101.3.4.2.1"),
            [0x05, 0x00]);
        var certId = TlsDer.EncodeSequence(
            hashAlg,
            TlsDer.EncodeOctetString(new byte[32]),
            TlsDer.EncodeOctetString(new byte[32]),
            TlsDer.EncodeInteger(new BigInteger(serial)));
        var singleFields = new List<byte[]>
        {
            certId,
            TlsDer.EncodeTlv(0x80, []),
            TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes("20261123120000Z")),
        };
        if (nextUpdate is not null)
        {
            singleFields.Add(TlsDer.EncodeTlv(0xa0, TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes(nextUpdate))));
        }

        var singleResponse = TlsDer.EncodeSequence(singleFields.ToArray());
        var responses = TlsDer.EncodeSequence(singleResponse);
        var responseData = TlsDer.EncodeSequence(
            TlsDer.EncodeTlv(0x82, new byte[32]),
            TlsDer.EncodeTlv(0x18, Encoding.ASCII.GetBytes("20261123120000Z")),
            responses);
        var sigAlg = TlsDer.EncodeSequence(TlsDer.EncodeOid("1.3.101.112"));
        var signature = Ed25519Sign(key, responseData);
        var basic = TlsDer.EncodeSequence(responseData, sigAlg, TlsDer.EncodeBitString(signature, 0));
        var responseBytes = TlsDer.EncodeSequence(
            TlsDer.EncodeOid("1.3.6.1.5.5.7.48.1.1"),
            TlsDer.EncodeOctetString(basic));
        return TlsDer.EncodeSequence(
            TlsDer.EncodeTlv(0x0a, [0x00]),
            TlsDer.EncodeTlv(0xa0, responseBytes));
    }

    [Fact]
    public void Ed25519GeneratedOcspMissingNextUpdateAndGood()
    {
        var caKey = new Ed25519PrivateKeyParameters(Enumerable.Repeat((byte)9, 32).ToArray(), 0);
        var caPublic = caKey.GeneratePublicKey().GetEncoded();
        var caSpki = Ed25519Spki(caPublic);
        var caSubject = Ed25519Name("Ed OCSP CA");
        var caCert = Ed25519Certificate(1, caSubject, caSubject, caSpki, caKey);
        var leafSubject = Ed25519Name("ed-ocsp-peer");
        var leafCert = Ed25519Certificate(7, caSubject, leafSubject, caSpki, caKey);
        using var dir = new Fixtures.TempDirectory();
        var issuerPath = WriteTemp(dir, "ed-ocsp-ca.der", caCert);
        var crlPath = WriteTemp(
            dir,
            "ed-ocsp.crl",
            Ed25519Crl(caSubject, caKey, "20261130120000Z", null, false));
        Func<DateTimeOffset?> clock = TransportFixtures.ClockAt(1_795_435_200);

        using (var noNext = OcspServer(Ed25519OcspResponse(caKey, 7, null), 200))
        {
            var policy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
            {
                CrlFile = crlPath,
                IssuerCertFile = issuerPath,
                OcspUrl = noNext.Url,
                Clock = clock,
            });
            ExpectRevExact(
                () => policy.CheckPeerCertificateDer(leafCert, null),
                "OCSP response has no next-update time");
        }

        using (var good = OcspServer(Ed25519OcspResponse(caKey, 7, "20261130120000Z"), 200))
        {
            var goodPolicy = new TlsRevocationPolicy(new TlsRevocationPolicyInit
            {
                CrlFile = crlPath,
                IssuerCertFile = issuerPath,
                OcspUrl = good.Url,
                Clock = clock,
            });
            goodPolicy.CheckPeerCertificateDer(leafCert, null);
        }
    }

    [Fact]
    public void RevocationWiringHelpers()
    {
        using var dir = new Fixtures.TempDirectory();
        var caPath = dir.Join("ca.pem");
        File.WriteAllBytes(caPath, TransportFixtures.FixtureBytes("ca.pem"));
        var error = Assert.Throws<TlsRevocationException>(
            () => TlsRevocation.WitnessRevocationForCa(null, caPath));
        Assert.Equal("revocation policy unavailable", error.Message);
        File.WriteAllBytes(caPath + ".crl", TransportFixtures.FixtureBytes("crl-good.pem"));
        var options = new TlsRevocationPolicyOptions { Clock = TransportFixtures.FixedClock() };
        var checker = TlsRevocation.WitnessRevocationForCa(null, caPath, options);
        checker.CheckPeerCertificate(TransportFixtures.FixtureBytes("server.der"), TimeSpan.FromSeconds(2));

        var explicitChecker = TransportFixtures.Checker("crl-revoked.pem");
        var resolved = TlsRevocation.ResolveChecker(explicitChecker, caPath);
        ExpectRevExact(
            () => resolved.CheckPeerCertificate(TransportFixtures.FixtureBytes("server.der"), null),
            "peer certificate is revoked");
        var derived = TlsRevocation.ResolveChecker(null, caPath, options);
        derived.CheckPeerCertificate(TransportFixtures.FixtureBytes("server.der"), null);
    }
}
