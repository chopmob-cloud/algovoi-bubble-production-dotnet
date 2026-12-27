using System.Diagnostics;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Tests.Transport;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Services.WitnessFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class WitnessTlsRevocationTests
{
    [Fact]
    public void WitnessTlsRevocationDefaultPolicyWiring()
    {
        using var dir = new Fixtures.TempDirectory();
        var caPath = Path.Combine(dir.Path, "ca.pem");
        File.WriteAllBytes(caPath, FixtureBytes("ca.pem"));
        File.WriteAllBytes(caPath + ".crl", FixtureBytes("crl-good.pem"));
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys, options =>
        {
            options.ClientCaFile = caPath;
            options.Revocation = null;
            options.RevocationOptions = new TlsRevocationPolicyOptions
            {
                Clock = TransportFixtures.FixedClock(),
            };
        });
        var client = MakeClient(running.Port, keys, running.Public, options =>
        {
            options.CaFile = caPath;
            options.Revocation = null;
            options.RevocationOptions = new TlsRevocationPolicyOptions
            {
                Clock = TransportFixtures.FixedClock(),
            };
        });
        var receipt = client.Anchor("broker-audit", 1, D1);
        Assert.Equal(1, receipt.ObjectValue["sequence"].IntValue);
        running.Stop();
    }

    [Fact]
    public void WitnessTlsRevocationRefusesRevokedServerAndClient()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        using var running = StartServer(dir.Path, keys);
        var revokedServer = TlsPolicy("crl-revoked.pem");
        var client = MakeClient(running.Port, keys, running.Public, options =>
            options.Revocation = revokedServer);
        var error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", error.Message);
        running.Stop();

        using var secondDir = new Fixtures.TempDirectory();
        var revokedClient = TlsPolicy("crl-revoked-client.pem");
        using var second = StartServer(secondDir.Path, keys, options =>
            options.Revocation = revokedClient);
        var liveClient = MakeClient(second.Port, keys, second.Public);
        error = Assert.Throws<WitnessClientException>(
            () => liveClient.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", error.Message);
        second.Stop();
        var store = NewWitness(secondDir.Path);
        Assert.Null(store.Head("broker-audit"));
    }

    [Fact]
    public void WitnessTlsRevocationDeadlinesBoundSlowOcsp()
    {
        using var stall = new StalledTcpServer();
        var hangPolicy = TlsPolicy("crl-good.pem", init =>
        {
            init.OcspUrl = stall.Url("http");
            init.OcspTimeout = 5.0;
        });
        using var keys = new KeyDirectory();
        using var dir = new Fixtures.TempDirectory();
        using var running = StartServer(dir.Path, keys);
        var slowClient = MakeClient(running.Port, keys, running.Public, options =>
        {
            options.Timeout = 0.8;
            options.Revocation = hangPolicy;
        });
        var started = Stopwatch.StartNew();
        var error = Assert.Throws<WitnessClientException>(
            () => slowClient.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", error.Message);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(2));
        running.Stop();

        using var serverDir = new Fixtures.TempDirectory();
        using var slowServer = StartServer(serverDir.Path, keys, options =>
        {
            options.RequestTimeout = 1.0;
            options.Revocation = hangPolicy;
        });
        var client = MakeClient(slowServer.Port, keys, slowServer.Public);
        started = Stopwatch.StartNew();
        error = Assert.Throws<WitnessClientException>(
            () => client.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", error.Message);
        // The policy OCSP timeout is 5.0 s; exceeding the 1.0 s request budget
        // by more than 2.5 s still separates a bounded path from an uncapped one
        // while tolerating scheduler delay on a loaded parallel test run.
        Assert.True(started.Elapsed < TimeSpan.FromMilliseconds(3500), $"server OCSP deadline not enforced: {started.Elapsed}");
        slowServer.Stop();
        var store = NewWitness(serverDir.Path);
        Assert.Null(store.Head("broker-audit"));
    }

    [Fact]
    public void WitnessTlsRevocationMissingCrlFailsConstruction()
    {
        using var dir = new Fixtures.TempDirectory();
        var caPath = Path.Combine(dir.Path, "ca.pem");
        File.WriteAllBytes(caPath, FixtureBytes("ca.pem"));
        using var keys = new KeyDirectory();
        var publicKey = WitnessKeypair().Public;
        var clientOptions = ClientOptions(keys, publicKey);
        clientOptions.CaFile = caPath;
        clientOptions.Revocation = null;
        var error = Assert.Throws<WitnessClientException>(
            () => new WitnessClient("127.0.0.1", 443, clientOptions));
        Assert.Contains("witness TLS client revocation configuration failed", error.Message);

        var witness = NewWitness(dir.Path);
        var serverOptions = new WitnessTlsServerOptions
        {
            CertFile = FixturePath("server.pem"),
            KeyFile = keys.KeyPath("server.key"),
            ClientCaFile = caPath,
            AllowedCallers = new List<string> { "app-a" },
            StreamGrants = Grants(),
            MaxRequestBytes = null,
            RequestTimeout = null,
            MaxConnections = null,
            Revocation = null,
        };
        var serverError = Assert.Throws<WitnessServiceException>(
            () => new WitnessTlsServer(witness, "127.0.0.1", 0, serverOptions));
        Assert.Contains("witness TLS server revocation configuration failed", serverError.Message);
    }

    [Fact]
    public void WitnessTlsRevocationRefusesStaleFutureWrongIssuerAndBadSignatureCrl()
    {
        using var keys = new KeyDirectory();
        foreach (var crl in new[]
        {
            "crl-stale.pem",
            "crl-future.pem",
            "crl-wrong-issuer.pem",
            "crl-bad-sig.pem",
        })
        {
            using var dir = new Fixtures.TempDirectory();
            using var running = StartServer(dir.Path, keys);
            var policy = TlsPolicy(crl);
            var client = MakeClient(running.Port, keys, running.Public, options =>
                options.Revocation = policy);
            var error = Assert.Throws<WitnessClientException>(
                () => client.Anchor("broker-audit", 1, D1));
            Assert.True(
                error.Message.Contains("witness TLS transport failed", StringComparison.Ordinal),
                $"{crl}: {error.Message}");
            running.Stop();
            var store = NewWitness(dir.Path);
            Assert.Null(store.Head("broker-audit"));
        }

        using var staleDir = new Fixtures.TempDirectory();
        var stale = TlsPolicy("crl-stale.pem");
        using var staleServer = StartServer(staleDir.Path, keys, options =>
            options.Revocation = stale);
        var staleClient = MakeClient(staleServer.Port, keys, staleServer.Public);
        var staleError = Assert.Throws<WitnessClientException>(
            () => staleClient.Anchor("broker-audit", 1, D1));
        Assert.Contains("witness TLS transport failed", staleError.Message);
        staleServer.Stop();
        var staleStore = NewWitness(staleDir.Path);
        Assert.Null(staleStore.Head("broker-audit"));
    }
}
