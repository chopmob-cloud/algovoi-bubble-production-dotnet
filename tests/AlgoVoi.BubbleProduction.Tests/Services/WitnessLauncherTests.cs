using System.Globalization;
using System.Net;
using System.Net.Sockets;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Tests.Transport;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Services.WitnessFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class WitnessLauncherTests
{
    private static CanonValue BaseEnv()
    {
        var fields = new Dictionary<string, CanonValue>(StringComparer.Ordinal)
        {
            ["BUBBLE_WITNESS_KEY_FILE"] = CanonValue.String("/etc/bubble-witness/witness.key"),
            ["BUBBLE_WITNESS_STATE_PATH"] = CanonValue.String("/var/lib/bubble-witness/witness.json"),
            ["BUBBLE_WITNESS_HOST"] = CanonValue.String("witness-host"),
            ["BUBBLE_WITNESS_BROKER_HOST"] = CanonValue.String("broker-host"),
            ["BUBBLE_WITNESS_BIND_HOST"] = CanonValue.String("0.0.0.0"),
            ["BUBBLE_WITNESS_PORT"] = CanonValue.String("8443"),
            ["BUBBLE_WITNESS_CERTFILE"] = CanonValue.String("/etc/bubble-witness/tls/server.pem"),
            ["BUBBLE_WITNESS_KEYFILE"] = CanonValue.String("/etc/bubble-witness/tls/server.key"),
            ["BUBBLE_WITNESS_CLIENT_CA_FILE"] = CanonValue.String("/etc/bubble-witness/tls/client-ca.pem"),
            ["BUBBLE_WITNESS_ALLOWED_CALLERS"] = CanonValue.String("app-a, app-b"),
            ["BUBBLE_WITNESS_STREAM_GRANTS"] = CanonValue.String("app-a:broker-audit, app-b:broker-audit"),
        };
        return CanonValue.Object(fields.Select(pair =>
            new KeyValuePair<string, CanonValue>(pair.Key, pair.Value)));
    }

    private static CanonValue Set(CanonValue env, string key, string value)
    {
        var pairs = env.ObjectValue
            .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value))
            .ToList();
        var index = pairs.FindIndex(pair => string.Equals(pair.Key, key, StringComparison.Ordinal));
        if (index >= 0)
        {
            pairs[index] = new KeyValuePair<string, CanonValue>(key, CanonValue.String(value));
        }
        else
        {
            pairs.Add(new KeyValuePair<string, CanonValue>(key, CanonValue.String(value)));
        }

        return CanonValue.Object(pairs);
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static bool CanBind(int port)
    {
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool ConnectFails(int port)
    {
        try
        {
            using var tcp = new TcpClient();
            var task = tcp.ConnectAsync(IPAddress.Loopback, port);
            bool completed;
            try
            {
                completed = task.Wait(300);
            }
            catch (Exception)
            {
                return true;
            }

            return !completed || task.IsFaulted;
        }
        catch (Exception)
        {
            return true;
        }
    }

    private static CanonValue LauncherEnvironment(
        Fixtures.TempDirectory dir,
        KeyDirectory keys,
        HybridKeyPair keypair,
        string bindHost,
        int port)
    {
        var keyPath = Path.Combine(dir.Path, "witness.key");
        KeyStore.SaveHybridKeypair(keypair, keyPath);
        var caPath = Path.Combine(dir.Path, "ca.pem");
        File.WriteAllBytes(caPath, FixtureBytes("ca.pem"));
        File.WriteAllBytes(caPath + ".crl", FixtureBytes("crl-good.pem"));
        var env = BaseEnv();
        env = Set(env, "BUBBLE_WITNESS_KEY_FILE", keyPath);
        env = Set(env, "BUBBLE_WITNESS_STATE_PATH", Path.Combine(dir.Path, "witness.json"));
        env = Set(env, "BUBBLE_WITNESS_HOST", "witness.test");
        env = Set(env, "BUBBLE_WITNESS_BROKER_HOST", "broker.test");
        env = Set(env, "BUBBLE_WITNESS_BIND_HOST", bindHost);
        env = Set(env, "BUBBLE_WITNESS_PORT", port.ToString(CultureInfo.InvariantCulture));
        env = Set(env, "BUBBLE_WITNESS_CERTFILE", FixturePath("server.pem"));
        env = Set(env, "BUBBLE_WITNESS_KEYFILE", keys.KeyPath("server.key"));
        env = Set(env, "BUBBLE_WITNESS_CLIENT_CA_FILE", caPath);
        env = Set(env, "BUBBLE_WITNESS_ALLOWED_CALLERS", "app-a");
        env = Set(env, "BUBBLE_WITNESS_STREAM_GRANTS", "app-a:broker-audit");
        env = Set(env, "BUBBLE_WITNESS_MEMLOCK", "0");
        return env;
    }

    [Fact]
    public void WitnessLauncherParseConfig()
    {
        var config = WitnessLauncher.ParseWitnessConfig(BaseEnv());
        Assert.Equal(8443L, config.Port);
        Assert.Equal(new List<string> { "app-a", "app-b" }, config.AllowedCallers);
        Assert.Equal(5.0, config.RequestTimeout);
        Assert.Equal(16L, config.MaxConnections);
        Assert.True(config.Memlock);
        Assert.Contains("hidden", config.ToString());
        Assert.Equal("witness-1", config.KeyId);
        Assert.Equal(string.Empty, config.MetricsHost);
        Assert.Equal(0L, config.MetricsPort);
        Assert.EndsWith("server.key", config.TlsKeyFile, StringComparison.Ordinal);
        Assert.Equal(2, config.StreamGrants.Count);
        Assert.Equal("app-a", config.StreamGrants[0].Key);
        Assert.Equal("app-b", config.StreamGrants[1].Key);
        Assert.Equal(new List<string> { "broker-audit" }, config.StreamGrants[0].Value);
        Assert.Equal(new List<string> { "broker-audit" }, config.StreamGrants[1].Value);
    }

    [Fact]
    public void WitnessLauncherParseConfigRefusesBadValues()
    {
        var baseline = BaseEnv();
        foreach (var key in WitnessLauncher.RequiredEnv)
        {
            var bad = Set(baseline, key, "");
            var error = Assert.Throws<LauncherException>(
                () => WitnessLauncher.ParseWitnessConfig(bad));
            Assert.True(
                error.Message.Contains("missing configuration", StringComparison.Ordinal),
                $"{key}: {error.Message}");
        }

        var cases = new (string Key, string Value, string Want)[]
        {
            ("BUBBLE_WITNESS_PORT", "not-a-port", "invalid numeric configuration"),
            ("BUBBLE_WITNESS_PORT", "-1", "witness port out of range"),
            ("BUBBLE_WITNESS_PORT", "65536", "witness port out of range"),
            ("BUBBLE_WITNESS_REQUEST_TIMEOUT", "0", "request timeout must be a positive finite number"),
            ("BUBBLE_WITNESS_REQUEST_TIMEOUT", "inf", "request timeout must be a positive finite number"),
            ("BUBBLE_WITNESS_REQUEST_TIMEOUT", "1e30", "request timeout out of range"),
            ("BUBBLE_WITNESS_MAX_CONNECTIONS", "0", "max connections out of range"),
            ("BUBBLE_WITNESS_MAX_CONNECTIONS", "129", "max connections out of range"),
            ("BUBBLE_WITNESS_ALLOWED_CALLERS", " , ", "allowed callers must not be empty"),
            ("BUBBLE_WITNESS_STREAM_GRANTS", "ghost:broker-audit", "stream grant names an unknown caller or stream"),
            ("BUBBLE_WITNESS_STREAM_GRANTS", "app-a-broker-audit", "stream grants must be caller:stream pairs"),
            ("BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1", "metrics host and port must be set together"),
        };
        foreach (var item in cases)
        {
            var bad = Set(baseline, item.Key, item.Value);
            var error = Assert.Throws<LauncherException>(
                () => WitnessLauncher.ParseWitnessConfig(bad));
            Assert.True(
                error.Message.Contains(item.Want, StringComparison.Ordinal),
                $"{item.Key}={item.Value}: expected {item.Want}, got {error.Message}");
        }

        var mappingError = Assert.Throws<LauncherException>(
            () => WitnessLauncher.ParseWitnessConfigValue(CanonValue.Array()));
        Assert.Contains("environment must be a mapping", mappingError.Message);
        var withMetrics = Set(
            Set(BaseEnv(), "BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1"),
            "BUBBLE_WITNESS_METRICS_PORT",
            "9102");
        var config = WitnessLauncher.ParseWitnessConfig(withMetrics);
        Assert.Equal(9102L, config.MetricsPort);
        var badMetrics = Assert.Throws<LauncherException>(
            () => WitnessLauncher.ParseWitnessConfig(
                Set(withMetrics, "BUBBLE_WITNESS_METRICS_PORT", "0")));
        Assert.Contains("metrics port out of range", badMetrics.Message);
        var badMetricsText = Assert.Throws<LauncherException>(
            () => WitnessLauncher.ParseWitnessConfig(
                Set(withMetrics, "BUBBLE_WITNESS_METRICS_PORT", "abc")));
        Assert.Contains("metrics port must be numeric", badMetricsText.Message);
        var keyIdEnv = Set(BaseEnv(), "BUBBLE_WITNESS_KEY_ID", "  ");
        Assert.Equal(
            "witness-1",
            WitnessLauncher.ParseWitnessConfig(keyIdEnv).KeyId);
        var memlockOff = Set(BaseEnv(), "BUBBLE_WITNESS_MEMLOCK", "false");
        Assert.False(WitnessLauncher.ParseWitnessConfig(memlockOff).Memlock);
    }

    [Fact]
    public void WitnessLauncherMainMissingConfigurationCliContract()
    {
        var empty = CanonValue.Object();
        var (code, output) = WitnessLauncher.WitnessMainReport(empty, null);
        Assert.Equal(2, code);
        Assert.Contains("missing configuration", output.ToLowerInvariant());
        Assert.Contains("\"ok\": false", output);
    }

    [Fact]
    public void WitnessLauncherLockMemory()
    {
        if (OperatingSystem.IsWindows())
        {
            WitnessLauncher.LockMemory();
        }
        else
        {
            var error = Assert.Throws<LauncherException>(() => WitnessLauncher.LockMemory());
            Assert.Contains("memory locking failed; refusing to start", error.Message);
        }
    }

    [Fact]
    public void WitnessLauncherBuildValidatesKeyAndMetrics()
    {
        var config = WitnessLauncher.ParseWitnessConfig(BaseEnv());
        var error = Assert.Throws<WitnessStartupException>(
            () => WitnessLauncher.BuildWitnessServer(config, null));
        Assert.Contains("key file is missing or unsafe", error.Message);
        Assert.False(error.IsLauncher);
        error = Assert.Throws<WitnessStartupException>(
            () => WitnessLauncher.BuildWitnessServer(config, new ProductionMetrics()));
        Assert.Contains("key file is missing or unsafe", error.Message);
    }

    [Fact]
    public void WitnessLauncherMainStopsMetricsWhenServerStartFails()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        var blocked = new TcpListener(IPAddress.Loopback, 0);
        blocked.Start();
        var busyPort = ((IPEndPoint)blocked.LocalEndpoint).Port;
        var metricsPort = FreePort();
        var keypair = HybridKeyPair.Generate();
        try
        {
            var env = LauncherEnvironment(dir, keys, keypair, "127.0.0.1", busyPort);
            env = Set(env, "BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1");
            env = Set(
                env,
                "BUBBLE_WITNESS_METRICS_PORT",
                metricsPort.ToString(CultureInfo.InvariantCulture));
            var (code, output) = WitnessLauncher.WitnessMainReport(env, null);
            Assert.True(code == 3, $"unexpected output: {output}");
            Assert.Contains("\"error\": \"witness startup failed\"", output);
            Assert.True(CanBind(metricsPort), "metrics port was not freed");
        }
        finally
        {
            blocked.Stop();
        }
    }

    [Fact]
    public void WitnessLauncherGracefulShutdown()
    {
        using var dir = new Fixtures.TempDirectory();
        using var keys = new KeyDirectory();
        var port = FreePort();
        var metricsPort = FreePort();
        var keypair = HybridKeyPair.Generate();
        var publicKey = keypair.Public;
        var env = LauncherEnvironment(dir, keys, keypair, "127.0.0.1", port);
        env = Set(env, "BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1");
        env = Set(
            env,
            "BUBBLE_WITNESS_METRICS_PORT",
            metricsPort.ToString(CultureInfo.InvariantCulture));
        var shutdown = new AnchorOnShutdown
        {
            Port = port,
            Keys = keys,
            Public = publicKey,
        };
        var (code, output) = WitnessLauncher.WitnessMainReport(
            env,
            shutdown,
            new TlsRevocationPolicyOptions { Clock = TransportFixtures.FixedClock() });
        Assert.True(code == 0, $"unexpected output: {output}");
        Assert.Equal(string.Empty, output);
        Assert.True(shutdown.Ran, "shutdown hook did not run");
        Assert.True(ConnectFails(port), "witness listener still accepting after stop");
        Assert.True(CanBind(metricsPort), "metrics port was not freed");
        var store = new Witness(
            keypair,
            Path.Combine(dir.Path, "witness.json"),
            new WitnessOptions
            {
                Host = "witness.test",
                BrokerHost = "broker.test",
                KeyId = "witness-1",
            });
        var head = store.Head("broker-audit");
        Assert.NotNull(head);
        Assert.Equal(1, head!.ObjectValue["sequence"].IntValue);
    }

    private sealed class AnchorOnShutdown : IWitnessShutdown
    {
        public required int Port { get; init; }

        public required KeyDirectory Keys { get; init; }

        public required HybridPublicKey Public { get; init; }

        public bool Ran { get; private set; }

        public void WaitForShutdown()
        {
            var options = ClientOptions(Keys, Public);
            var client = new WitnessClient("127.0.0.1", Port, options);
            var receipt = client.Anchor("broker-audit", 1, D1);
            Assert.Equal(1, receipt.ObjectValue["sequence"].IntValue);
            Ran = true;
        }
    }
}
