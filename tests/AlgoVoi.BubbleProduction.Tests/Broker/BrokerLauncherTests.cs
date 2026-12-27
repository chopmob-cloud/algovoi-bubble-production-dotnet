using System.Globalization;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Broker;

public sealed class BrokerLauncherTests
{
    private const string AnchorSchema = "bubble-production-anchor-public-v1";
    private const string CallersSchema = "bubble-production-callers-v1";
    private static readonly string SignAlgorithm = BrokerService.SignAlgorithm;

    private sealed class FakeRuntime : IBrokerAuditRuntime
    {
        private readonly MemoryAuditSink _audit = new();

        public bool FailLauncher { get; set; }

        public bool FailOther { get; set; }

        public int BuildCalls { get; private set; }

        public IBrokerAuditSink BuildAudit(
            BrokerConfig config,
            HybridKeyPair keypair,
            HybridPublicKey anchorPublic,
            ProductionMetrics metrics)
        {
            BuildCalls++;
            if (FailLauncher)
            {
                throw BrokerStartupException.Launcher(new LauncherException("runtime launcher failure"));
            }

            if (FailOther)
            {
                throw BrokerStartupException.Other("runtime other failure");
            }

            return _audit;
        }

        public void WaitForShutdown()
        {
        }
    }

    private static Dictionary<string, CanonValue> BaseEnvDict() => new(StringComparer.Ordinal)
    {
        ["BUBBLE_BROKER_KEY_FILE"] = CanonValue.String("/etc/bubble-broker/broker.key"),
        ["BUBBLE_BROKER_STATE"] = CanonValue.String("/var/lib/bubble-broker/broker-state.json"),
        ["BUBBLE_BROKER_AUDIT"] = CanonValue.String("/var/lib/bubble-broker/audit.jsonl"),
        ["BUBBLE_BROKER_SOCKET"] = CanonValue.String("/run/bubble-broker/broker.sock"),
        ["BUBBLE_BROKER_ALLOWED_UID"] = CanonValue.String("983"),
        ["BUBBLE_BROKER_CALLERS_FILE"] = CanonValue.String("/etc/bubble-broker/callers.json"),
        ["BUBBLE_WITNESS_ENDPOINT"] = CanonValue.String("witness.example:8443"),
        ["BUBBLE_WITNESS_CA_FILE"] = CanonValue.String("/etc/bubble-broker/tls/witness-ca.pem"),
        ["BUBBLE_WITNESS_CERTFILE"] = CanonValue.String("/etc/bubble-broker/tls/broker-client.pem"),
        ["BUBBLE_WITNESS_KEYFILE"] = CanonValue.String("/etc/bubble-broker/tls/broker-client.key"),
        ["BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE"] = CanonValue.String("/etc/bubble-broker/tls/witness-anchor.json"),
    };

    private static CanonValue BaseEnv() => CanonValue.Object(BaseEnvDict());

    private static CanonValue EnvWith(string key, CanonValue value)
    {
        var env = BaseEnvDict();
        env[key] = value;
        return CanonValue.Object(env);
    }

    private static CanonValue EnvWithout(string key)
    {
        var env = BaseEnvDict();
        env.Remove(key);
        return CanonValue.Object(env);
    }

    private static string ParseError(CanonValue env) =>
        Assert.Throws<LauncherException>(() => BrokerLauncher.ParseBrokerConfig(env)).Message;

    private static void WriteAnchor(string path, HybridPublicKey publicKey) =>
        File.WriteAllText(
            path,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(AnchorSchema)),
                ("classical_public_hex", CanonValue.String(Bytes.BytesToHex(publicKey.Classical))),
                ("pqc_public_hex", CanonValue.String(Bytes.BytesToHex(publicKey.Pqc))))));

    private static Dictionary<string, CanonValue> CallerEntryDict(
        string callerId,
        HybridPublicKey publicKey,
        string[] operations,
        string[] algorithms,
        string[] keyIds) => new(StringComparer.Ordinal)
    {
        ["caller_id"] = CanonValue.String(callerId),
        ["classical_public_hex"] = CanonValue.String(Bytes.BytesToHex(publicKey.Classical)),
        ["pqc_public_hex"] = CanonValue.String(Bytes.BytesToHex(publicKey.Pqc)),
        ["operations"] = CanonValue.Array(operations.Select(item => CanonValue.String(item)).ToArray()),
        ["algorithms"] = CanonValue.Array(algorithms.Select(item => CanonValue.String(item)).ToArray()),
        ["key_ids"] = CanonValue.Array(keyIds.Select(item => CanonValue.String(item)).ToArray()),
    };

    private static void WriteCallers(string path, params CanonValue[] callers) =>
        File.WriteAllText(
            path,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(CallersSchema)),
                ("callers", CanonValue.Array(callers)))));

    private sealed class TestEnv : IDisposable
    {
        public TestEnv()
        {
            var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
            var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
            var witness = BrokerFixtures.DeterministicKeyPair(5, 6);
            var keyPath = SharedTemp.Join("broker.key");
            KeyStore.SaveHybridKeypair(broker, keyPath);
            var anchorPath = SharedTemp.Join("anchor.json");
            WriteAnchor(anchorPath, witness.Public);
            var callersPath = SharedTemp.Join("callers.json");
            WriteCallers(
                callersPath,
                CanonValue.Object(CallerEntryDict(
                    "app-a",
                    caller.Public,
                    ["health", "public_key", "sign"],
                    [SignAlgorithm],
                    ["key-1"])));
            var env = BaseEnvDict();
            env["BUBBLE_BROKER_KEY_FILE"] = CanonValue.String(keyPath);
            env["BUBBLE_BROKER_STATE"] = CanonValue.String(SharedTemp.Join("state.json"));
            env["BUBBLE_BROKER_AUDIT"] = CanonValue.String(SharedTemp.Join("audit.jsonl"));
            env["BUBBLE_BROKER_SOCKET"] = CanonValue.String(SharedTemp.Join("broker.sock"));
            env["BUBBLE_BROKER_CALLERS_FILE"] = CanonValue.String(callersPath);
            env["BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE"] = CanonValue.String(anchorPath);
            env["BUBBLE_BROKER_MEMLOCK"] = CanonValue.String("0");
            Env = CanonValue.Object(env);
        }

        public Fixtures.TempDirectory SharedTemp { get; } = new();

        public CanonValue Env { get; }

        public void Dispose() => SharedTemp.Dispose();
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "deploy", "reference", "bubble-broker.env.example")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("repository root not found");
    }

    [Fact]
    public void DefaultsAndDisplayHidePaths()
    {
        var config = BrokerLauncher.ParseBrokerConfig(BaseEnv());
        Assert.Equal("witness.example", config.WitnessHost);
        Assert.Equal(8443, config.WitnessPort);
        Assert.Equal("witness.example", config.WitnessServerName);
        Assert.Equal("bubble-broker", config.CallerId);
        Assert.Equal(983, config.AllowedUid);
        Assert.Equal(65_536, config.MaxRequestBytes);
        Assert.True(config.Memlock);
        Assert.Equal(string.Empty, config.MetricsHost);
        Assert.Equal(0, config.MetricsPort);
        Assert.Equal("/etc/bubble-broker/broker.key", config.KeyFile);
        Assert.Equal("/var/lib/bubble-broker/broker-state.json", config.StatePath);
        Assert.Equal("/var/lib/bubble-broker/audit.jsonl", config.AuditPath);
        Assert.Equal("/run/bubble-broker/broker.sock", config.SocketPath);
        Assert.Equal("/etc/bubble-broker/callers.json", config.CallersFile);
        Assert.Equal("/etc/bubble-broker/tls/witness-ca.pem", config.WitnessCaFile);
        Assert.Equal("/etc/bubble-broker/tls/broker-client.pem", config.WitnessCertfile);
        Assert.Equal("/etc/bubble-broker/tls/broker-client.key", config.WitnessKeyfile);
        Assert.Equal("/etc/bubble-broker/tls/witness-anchor.json", config.WitnessAnchorFile);
        Assert.Equal("BrokerConfig(<paths, key material and environment hidden>)", config.ToString());

        var error = Assert.Throws<LauncherException>(
            () => BrokerLauncher.ParseBrokerConfigValue(CanonValue.String("not a mapping")));
        Assert.Equal("environment must be a mapping", error.Message);
    }

    [Fact]
    public void EnvExampleIsAccepted()
    {
        var path = Path.Combine(RepoRoot(), "deploy", "reference", "bubble-broker.env.example");
        var text = File.ReadAllText(path);
        var env = new Dictionary<string, CanonValue>(StringComparer.Ordinal);
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var equals = line.IndexOf('=');
            Assert.True(equals > 0, "env assignment");
            env[line[..equals].Trim()] = CanonValue.String(line[(equals + 1)..].Trim());
        }

        var config = BrokerLauncher.ParseBrokerConfig(CanonValue.Object(env));
        Assert.Equal(983, config.AllowedUid);
        Assert.EndsWith("broker.key", config.KeyFile);
        Assert.Equal("witness.example", config.WitnessHost);
        Assert.Equal(8443, config.WitnessPort);
        Assert.Equal("witness.example", config.WitnessServerName);
        Assert.Equal("bubble-broker", config.CallerId);
        Assert.Equal(65_536, config.MaxRequestBytes);
        Assert.True(config.Memlock);
        Assert.Equal("127.0.0.1", config.MetricsHost);
        Assert.Equal(9101, config.MetricsPort);
    }

    [Fact]
    public void MissingAndEmptyRequiredEnvRefused()
    {
        foreach (var name in BrokerLauncher.RequiredEnv)
        {
            Assert.Equal($"missing configuration: {name}", ParseError(EnvWithout(name)));
            foreach (var blank in new[] { "", "   ", "\t\n" })
            {
                Assert.Equal(
                    $"missing configuration: {name}",
                    ParseError(EnvWith(name, CanonValue.String(blank))));
            }

            Assert.Equal(
                $"missing configuration: {name}",
                ParseError(EnvWith(name, CanonValue.Int(1))));
        }

        // The witness server name is optional.
        foreach (var value in new[]
        {
            CanonValue.String(string.Empty),
            CanonValue.String("   "),
            CanonValue.Null,
            CanonValue.Int(1),
        })
        {
            var config = BrokerLauncher.ParseBrokerConfig(EnvWith("BUBBLE_WITNESS_SERVER_NAME", value));
            Assert.Equal("witness.example", config.WitnessServerName);
        }

        var custom = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_WITNESS_SERVER_NAME", CanonValue.String("  custom.example  ")));
        Assert.Equal("custom.example", custom.WitnessServerName);
    }

    [Fact]
    public void WitnessEndpointMatrix()
    {
        var good = new (string Endpoint, string Host)[]
        {
            ("witness.example:8443", "witness.example"),
            ("[::1]:8443", "::1"),
            ("[0:0:0:0:0:0:0:1]:8443", "::1"),
            ("[::ffff:192.0.2.1]:8443", "::ffff:192.0.2.1"),
            ("[2001:db8::1]:8443", "2001:db8::1"),
            ("192.0.2.1:8443", "192.0.2.1"),
            ("127.0.0.1:8443", "127.0.0.1"),
            ("  witness.example:8443  ", "witness.example"),
        };
        foreach (var (endpoint, expectedHost) in good)
        {
            var config = BrokerLauncher.ParseBrokerConfig(
                EnvWith("BUBBLE_WITNESS_ENDPOINT", CanonValue.String(endpoint)));
            Assert.Equal(expectedHost, config.WitnessHost);
            Assert.Equal(8443, config.WitnessPort);
            Assert.Equal(expectedHost, config.WitnessServerName);
        }

        var bad = new (string Endpoint, string Error)[]
        {
            ("no-port", "witness endpoint must be host:port"),
            ("host:0", "witness port out of range"),
            ("host:70000", "witness port out of range"),
            (":8443", "witness endpoint must be host:port"),
            ("host:abc", "witness endpoint must be host:port"),
            ("host:\u00b2", "witness endpoint must be host:port"),
            ("*:8443", "wildcard witness endpoints are not allowed"),
            ("0.0.0.0:8443", "wildcard witness endpoints are not allowed"),
            ("[::]:8443", "wildcard witness endpoints are not allowed"),
            ("[0:0:0:0:0:0:0:0]:8443", "wildcard witness endpoints are not allowed"),
            ("[::ffff:0.0.0.0]:8443", "wildcard witness endpoints are not allowed"),
            ("host:1:2", "witness endpoint must be host:port"),
            ("::1", "witness endpoint must be host:port"),
            ("host :8443", "witness endpoint must not contain whitespace"),
            ("host:8443 extra", "witness endpoint must not contain whitespace"),
            ("[::1:8443", "witness endpoint must be host:port"),
            ("[::1]8443", "witness endpoint must be host:port"),
            ("[]:8443", "bracketed endpoint must be an IPv6 address"),
            ("[host]:8443", "bracketed endpoint must be an IPv6 address"),
            ("[::1%eth0]:8443", "bracketed endpoint must be an IPv6 address"),
            ("[2001:db8:::1]:8443", "bracketed endpoint must be an IPv6 address"),
        };
        foreach (var (endpoint, expected) in bad)
        {
            Assert.Equal(
                expected,
                ParseError(EnvWith("BUBBLE_WITNESS_ENDPOINT", CanonValue.String(endpoint))));
        }
    }

    [Fact]
    public void NumericAndSignerBackendConfiguration()
    {
        var uidCases = new (string Value, string Expected)[]
        {
            ("-1", "invalid UID or request bound"),
            ("abc", "invalid numeric configuration"),
            ("1.5", "invalid numeric configuration"),
            ("9007199254740992", "invalid numeric configuration"),
        };
        foreach (var (value, expected) in uidCases)
        {
            Assert.Equal(
                expected,
                ParseError(EnvWith("BUBBLE_BROKER_ALLOWED_UID", CanonValue.String(value))));
        }

        var trimmedUid = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_BROKER_ALLOWED_UID", CanonValue.String(" 983 ")));
        Assert.Equal(983, trimmedUid.AllowedUid);
        var signedUid = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_BROKER_ALLOWED_UID", CanonValue.String("+5")));
        Assert.Equal(5, signedUid.AllowedUid);
        Assert.Equal(
            "missing configuration: BUBBLE_BROKER_ALLOWED_UID",
            ParseError(EnvWith("BUBBLE_BROKER_ALLOWED_UID", CanonValue.Int(983))));

        foreach (var missing in new[]
        {
            EnvWithout("BUBBLE_BROKER_MAX_REQUEST_BYTES"),
            EnvWith("BUBBLE_BROKER_MAX_REQUEST_BYTES", CanonValue.Null),
        })
        {
            var config = BrokerLauncher.ParseBrokerConfig(missing);
            Assert.Equal(65_536, config.MaxRequestBytes);
        }

        var trimmedMax = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_BROKER_MAX_REQUEST_BYTES", CanonValue.String(" 65536 ")));
        Assert.Equal(65_536, trimmedMax.MaxRequestBytes);
        var maxCases = new (string Value, string Expected)[]
        {
            ("0", "invalid UID or request bound"),
            ("65537", "invalid UID or request bound"),
            ("-5", "invalid UID or request bound"),
            ("abc", "invalid numeric configuration"),
            ("9007199254740992", "invalid numeric configuration"),
            ("", "invalid numeric configuration"),
        };
        foreach (var (value, expected) in maxCases)
        {
            Assert.Equal(
                expected,
                ParseError(EnvWith("BUBBLE_BROKER_MAX_REQUEST_BYTES", CanonValue.String(value))));
        }

        foreach (var (key, value) in new[]
        {
            ("BUBBLE_BROKER_SIGNER_BACKEND", "pkcs11"),
            ("BUBBLE_BROKER_SIGNER_BACKEND", "software"),
            ("BUBBLE_BROKER_PKCS11_MODULE", "/usr/lib/pkcs11.so"),
        })
        {
            Assert.Equal(
                "signer backend configuration is not wired in this launcher",
                ParseError(EnvWith(key, CanonValue.String(value))));
        }

        foreach (var blank in new[] { "", "  ", "\t" })
        {
            Assert.NotNull(BrokerLauncher.ParseBrokerConfig(
                EnvWith("BUBBLE_BROKER_SIGNER_BACKEND", CanonValue.String(blank))));
            Assert.NotNull(BrokerLauncher.ParseBrokerConfig(
                EnvWith("BUBBLE_BROKER_PKCS11_MODULE", CanonValue.String(blank))));
        }

        var enabled = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_BROKER_MEMLOCK", CanonValue.String("1")));
        Assert.True(enabled.Memlock);
    }

    [Fact]
    public void MetricsCallerIdAndMemlockConfiguration()
    {
        Assert.Equal(
            "metrics host and port must be set together",
            ParseError(EnvWith("BUBBLE_BROKER_METRICS_HOST", CanonValue.String("127.0.0.1"))));
        Assert.Equal(
            "metrics host and port must be set together",
            ParseError(EnvWith("BUBBLE_BROKER_METRICS_PORT", CanonValue.String("9101"))));

        var env = BaseEnvDict();
        env["BUBBLE_BROKER_METRICS_HOST"] = CanonValue.String("127.0.0.1");
        env["BUBBLE_BROKER_METRICS_PORT"] = CanonValue.String(" 9101 ");
        var config = BrokerLauncher.ParseBrokerConfig(CanonValue.Object(env));
        Assert.Equal("127.0.0.1", config.MetricsHost);
        Assert.Equal(9101, config.MetricsPort);

        env = BaseEnvDict();
        env["BUBBLE_BROKER_METRICS_HOST"] = CanonValue.String("127.0.0.1");
        env["BUBBLE_BROKER_METRICS_PORT"] = CanonValue.String("abc");
        Assert.Equal("metrics port must be numeric", ParseError(CanonValue.Object(env)));

        foreach (var port in new[] { "0", "65536" })
        {
            env = BaseEnvDict();
            env["BUBBLE_BROKER_METRICS_HOST"] = CanonValue.String("127.0.0.1");
            env["BUBBLE_BROKER_METRICS_PORT"] = CanonValue.String(port);
            Assert.Equal("metrics port out of range", ParseError(CanonValue.Object(env)));
        }

        env = BaseEnvDict();
        env["BUBBLE_BROKER_METRICS_HOST"] = CanonValue.String("127.0.0.1");
        env["BUBBLE_BROKER_METRICS_PORT"] = CanonValue.String("-1");
        Assert.Equal("metrics port must be numeric", ParseError(CanonValue.Object(env)));

        env = BaseEnvDict();
        env["BUBBLE_BROKER_METRICS_HOST"] = CanonValue.Null;
        env["BUBBLE_BROKER_METRICS_PORT"] = CanonValue.Null;
        config = BrokerLauncher.ParseBrokerConfig(CanonValue.Object(env));
        Assert.Equal(string.Empty, config.MetricsHost);
        Assert.Equal(0, config.MetricsPort);

        Assert.Equal(
            "metrics host and port must be set together",
            ParseError(EnvWith("BUBBLE_BROKER_METRICS_HOST", CanonValue.Int(1))));

        foreach (var value in new[] { "0", "false", "False" })
        {
            var disabled = BrokerLauncher.ParseBrokerConfig(
                EnvWith("BUBBLE_BROKER_MEMLOCK", CanonValue.String(value)));
            Assert.False(disabled.Memlock, $"value {value}");
        }

        foreach (var value in new[] { "1", "true", "yes", "True", "on" })
        {
            var enabled = BrokerLauncher.ParseBrokerConfig(
                EnvWith("BUBBLE_BROKER_MEMLOCK", CanonValue.String(value)));
            Assert.True(enabled.Memlock, $"value {value}");
        }

        var nullMemlock = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_BROKER_MEMLOCK", CanonValue.Null));
        Assert.True(nullMemlock.Memlock);

        var callerConfig = BrokerLauncher.ParseBrokerConfig(
            EnvWith("BUBBLE_BROKER_CALLER_ID", CanonValue.String("  app-client  ")));
        Assert.Equal("app-client", callerConfig.CallerId);
        foreach (var value in new[] { "", "   " })
        {
            Assert.Equal(
                "caller id must not be empty",
                ParseError(EnvWith("BUBBLE_BROKER_CALLER_ID", CanonValue.String(value))));
        }
    }

    [Fact]
    public void AnchorPublicLoaderValidation()
    {
        using var temp = new Fixtures.TempDirectory();
        var witness = BrokerFixtures.DeterministicKeyPair(11, 12);
        var path = Path.Combine(temp.Path, "anchor.json");
        WriteAnchor(path, witness.Public);
        var loaded = BrokerLauncher.LoadAnchorPublic(path);
        Assert.Equal(
            Canon.Dumps(witness.Public.ToCanon()),
            Canon.Dumps(loaded.ToCanon()));

        string AnchorError(string filePath) =>
            Assert.Throws<LauncherException>(() => BrokerLauncher.LoadAnchorPublic(filePath)).Message;

        Assert.Equal("anchor public file is missing or unsafe", AnchorError(Path.Combine(temp.Path, "missing.json")));
        Assert.Equal("anchor public file is missing or unsafe", AnchorError(temp.Path));

        var invalid = Path.Combine(temp.Path, "invalid.json");
        File.WriteAllText(invalid, "{not json");
        Assert.Equal("anchor public file is invalid", AnchorError(invalid));
        File.WriteAllBytes(invalid, [0xff, 0xfe]);
        Assert.Equal("anchor public file is invalid", AnchorError(invalid));
        File.WriteAllText(invalid, "[]");
        Assert.Equal("anchor public file has unexpected fields", AnchorError(invalid));
        File.WriteAllText(
            invalid,
            Canon.Dumps(CanonValue.Object(("schema", CanonValue.String(AnchorSchema)))));
        Assert.Equal("anchor public file has unexpected fields", AnchorError(invalid));

        File.WriteAllText(
            invalid,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String("other")),
                ("classical_public_hex", CanonValue.String(Bytes.BytesToHex(witness.Public.Classical))),
                ("pqc_public_hex", CanonValue.String(Bytes.BytesToHex(witness.Public.Pqc))))));
        Assert.Equal("anchor public file schema is not supported", AnchorError(invalid));

        File.WriteAllText(
            invalid,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(AnchorSchema)),
                ("classical_public_hex", CanonValue.Int(1)),
                ("pqc_public_hex", CanonValue.String(Bytes.BytesToHex(witness.Public.Pqc))))));
        Assert.Equal("anchor public file is invalid", AnchorError(invalid));

        File.WriteAllText(
            invalid,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(AnchorSchema)),
                ("classical_public_hex", CanonValue.String("zz")),
                ("pqc_public_hex", CanonValue.String(Bytes.BytesToHex(witness.Public.Pqc))))));
        Assert.Equal("anchor public file is invalid", AnchorError(invalid));

        File.WriteAllText(
            invalid,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(AnchorSchema)),
                ("classical_public_hex", CanonValue.String("00")),
                ("pqc_public_hex", CanonValue.String("00")))));
        Assert.Equal("anchor public file is invalid", AnchorError(invalid));

        if (!OperatingSystem.IsWindows())
        {
            var link = Path.Combine(temp.Path, "anchor-link.json");
            File.CreateSymbolicLink(link, path);
            Assert.Equal("anchor public file is missing or unsafe", AnchorError(link));
        }
    }

    [Fact]
    public void CallersFileLoaderValidation()
    {
        using var temp = new Fixtures.TempDirectory();
        var callerA = BrokerFixtures.DeterministicKeyPair(21, 22);
        var callerB = BrokerFixtures.DeterministicKeyPair(23, 24);
        var path = Path.Combine(temp.Path, "callers.json");
        WriteCallers(
            path,
            CanonValue.Object(CallerEntryDict(
                "app-a", callerA.Public, ["health", "sign"], [SignAlgorithm], ["key-1"])),
            CanonValue.Object(CallerEntryDict(
                "app-b", callerB.Public, ["public_key"], [SignAlgorithm], [])));
        var loaded = BrokerLauncher.LoadCallers(path);
        Assert.Equal(2, loaded.Count);
        var a = loaded["app-a"];
        Assert.Equal(Canon.Dumps(callerA.Public.ToCanon()), Canon.Dumps(a.PublicKey.ToCanon()));
        Assert.Equal(new[] { "health", "sign" }, a.Operations.ToArray());
        Assert.Equal(new[] { "key-1" }, a.KeyIds.ToArray());
        var b = loaded["app-b"];
        Assert.Empty(b.KeyIds);

        string CallersError(string filePath) =>
            Assert.Throws<LauncherException>(() => BrokerLauncher.LoadCallers(filePath)).Message;

        Assert.Equal("callers file is missing or unsafe", CallersError(Path.Combine(temp.Path, "missing.json")));
        Assert.Equal("callers file is missing or unsafe", CallersError(temp.Path));

        var badPath = Path.Combine(temp.Path, "bad.json");
        File.WriteAllText(badPath, "{not json");
        Assert.Equal("callers file is unreadable or malformed", CallersError(badPath));
        File.WriteAllBytes(badPath, [0xff]);
        Assert.Equal("callers file is unreadable or malformed", CallersError(badPath));
        File.WriteAllText(badPath, "[]");
        Assert.Equal("callers file has unexpected fields", CallersError(badPath));

        File.WriteAllText(
            badPath,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String("other")),
                ("callers", CanonValue.Array()))));
        Assert.Equal("callers file schema is not supported", CallersError(badPath));

        File.WriteAllText(
            badPath,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(CallersSchema)),
                ("callers", CanonValue.Array()),
                ("extra", CanonValue.Int(1)))));
        Assert.Equal("callers file has unexpected fields", CallersError(badPath));

        WriteCallers(badPath);
        Assert.Equal("callers must be a non-empty list", CallersError(badPath));
        File.WriteAllText(
            badPath,
            Canon.Dumps(CanonValue.Object(
                ("schema", CanonValue.String(CallersSchema)),
                ("callers", CanonValue.Int(1)))));
        Assert.Equal("callers must be a non-empty list", CallersError(badPath));

        WriteCallers(badPath, CanonValue.String("not an object"));
        Assert.Equal("caller entry has unexpected fields", CallersError(badPath));

        var validEntry = CallerEntryDict("app-a", callerA.Public, ["health"], [SignAlgorithm], []);
        var extraEntry = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["extra"] = CanonValue.Int(1),
        };
        WriteCallers(badPath, CanonValue.Object(extraEntry));
        Assert.Equal("caller entry has unexpected fields", CallersError(badPath));

        var badOps = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["operations"] = CanonValue.String("health"),
        };
        WriteCallers(badPath, CanonValue.Object(badOps));
        Assert.Equal("caller entry has unexpected fields", CallersError(badPath));

        var badOpItem = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["operations"] = CanonValue.Array(CanonValue.String("health"), CanonValue.Int(1)),
        };
        WriteCallers(badPath, CanonValue.Object(badOpItem));
        Assert.Equal("caller entry has unexpected fields", CallersError(badPath));

        var badHex = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["classical_public_hex"] = CanonValue.String("zz"),
        };
        WriteCallers(badPath, CanonValue.Object(badHex));
        Assert.Equal("caller entry is invalid", CallersError(badPath));

        var badPqc = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["pqc_public_hex"] = CanonValue.String("00"),
        };
        WriteCallers(badPath, CanonValue.Object(badPqc));
        Assert.Equal("caller entry is invalid", CallersError(badPath));

        var badId = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["caller_id"] = CanonValue.String("bad caller"),
        };
        WriteCallers(badPath, CanonValue.Object(badId));
        Assert.Equal("caller entry is invalid", CallersError(badPath));

        var badOperation = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["operations"] = CanonValue.Array(CanonValue.String("rotate")),
        };
        WriteCallers(badPath, CanonValue.Object(badOperation));
        Assert.Equal("caller entry is invalid", CallersError(badPath));

        var badIdType = new Dictionary<string, CanonValue>(validEntry, StringComparer.Ordinal)
        {
            ["caller_id"] = CanonValue.Int(1),
        };
        WriteCallers(badPath, CanonValue.Object(badIdType));
        Assert.Equal("caller entry is invalid", CallersError(badPath));

        WriteCallers(badPath, CanonValue.Object(validEntry), CanonValue.Object(validEntry));
        Assert.Equal("duplicate caller_id", CallersError(badPath));
    }

    private static (bool IsLauncher, string Message) StartupError(
        BrokerConfig config,
        ProductionMetrics? metrics,
        IBrokerAuditRuntime? runtime)
    {
        var error = Assert.Throws<BrokerStartupException>(
            () => BrokerLauncher.BuildBrokerServer(config, metrics, runtime));
        return (error.IsLauncher, error.Message);
    }

    [Fact]
    public void BuildBrokerServerWiringAndErrorClassification()
    {
        using var setup = new TestEnv();
        var config = BrokerLauncher.ParseBrokerConfig(setup.Env);
        var runtime = new FakeRuntime();

        var failLauncher = new FakeRuntime { FailLauncher = true };
        var (isLauncher, message) = StartupError(config, null, failLauncher);
        Assert.True(isLauncher);
        Assert.Equal("runtime launcher failure", message);

        var failOther = new FakeRuntime { FailOther = true };
        (isLauncher, message) = StartupError(config, null, failOther);
        Assert.False(isLauncher);
        Assert.Equal("runtime other failure", message);

        var missingCallers = BrokerLauncher.ParseBrokerConfig(setup.Env);
        missingCallers.CallersFile = Path.Combine(setup.SharedTemp.Path, "missing.json");
        (isLauncher, message) = StartupError(missingCallers, null, runtime);
        Assert.True(isLauncher);
        Assert.Equal("callers file is missing or unsafe", message);

        var missingAnchor = BrokerLauncher.ParseBrokerConfig(setup.Env);
        missingAnchor.WitnessAnchorFile = Path.Combine(setup.SharedTemp.Path, "missing-anchor.json");
        (isLauncher, message) = StartupError(missingAnchor, null, runtime);
        Assert.True(isLauncher);
        Assert.Equal("anchor public file is missing or unsafe", message);

        var missingKey = BrokerLauncher.ParseBrokerConfig(setup.Env);
        missingKey.KeyFile = Path.Combine(setup.SharedTemp.Path, "missing.key");
        (isLauncher, _) = StartupError(missingKey, null, runtime);
        Assert.False(isLauncher);

        if (BrokerPlatform.PeerCredentialsSupported())
        {
            using (var server = BrokerLauncher.BuildBrokerServer(config, null, runtime))
            {
                Assert.NotNull(server.Metrics);
                server.Start();
                Assert.True(File.Exists(config.SocketPath));
                server.Stop();
                Assert.False(File.Exists(config.SocketPath));
            }

            var metrics = new ProductionMetrics();
            using (var server = BrokerLauncher.BuildBrokerServer(config, metrics, runtime))
            {
                Assert.Same(metrics, server.Metrics);
            }
        }
        else
        {
            // Without SO_PEERCRED the launcher's required allowed UID cannot be
            // enforced, so the server constructor refuses fail-closed as a
            // launcher policy error.
            (isLauncher, message) = StartupError(config, null, runtime);
            Assert.True(isLauncher);
            Assert.Equal(BrokerPlatform.SoPeerCredUnavailable, message);
            var metrics = new ProductionMetrics();
            (isLauncher, message) = StartupError(config, metrics, runtime);
            Assert.True(isLauncher);
            Assert.Equal(BrokerPlatform.SoPeerCredUnavailable, message);
        }
    }

    [Fact]
    public void MainReportExitCodesAndMessages()
    {
        var invalid = EnvWithout("BUBBLE_BROKER_KEY_FILE");
        var (code, output) = BrokerLauncher.BrokerMainReport(invalid, null);
        Assert.Equal(2, code);
        Assert.Equal(
            "{\"error\": \"missing configuration: BUBBLE_BROKER_KEY_FILE\", \"ok\": false}",
            output);

        using var setup = new TestEnv();
        var runtime = new FakeRuntime();

        // Runtime build failures map launcher failures to code 2 and other
        // failures to code 3.
        var failLauncher = new FakeRuntime { FailLauncher = true };
        (code, output) = BrokerLauncher.BrokerMainReport(setup.Env, failLauncher);
        Assert.Equal(2, code);
        Assert.Equal("{\"error\": \"runtime launcher failure\", \"ok\": false}", output);

        var failOther = new FakeRuntime { FailOther = true };
        (code, output) = BrokerLauncher.BrokerMainReport(setup.Env, failOther);
        Assert.Equal(3, code);
        Assert.Equal("{\"error\": \"broker startup failed\", \"ok\": false}", output);

        // Missing runtime after a successful config parse is a startup failure.
        (code, output) = BrokerLauncher.BrokerMainReport(setup.Env, null);
        Assert.Equal(3, code);
        Assert.Equal("{\"error\": \"broker startup failed\", \"ok\": false}", output);

        // Successful startup/shutdown where SO_PEERCRED is available; otherwise
        // the required allowed UID gate is a launcher policy refusal.
        (code, output) = BrokerLauncher.BrokerMainReport(setup.Env, runtime);
        if (BrokerPlatform.PeerCredentialsSupported())
        {
            Assert.Equal(0, code);
            Assert.Equal(string.Empty, output);
        }
        else
        {
            Assert.Equal(2, code);
            Assert.Equal(
                "{\"error\": \"" + BrokerPlatform.SoPeerCredUnavailable + "\", \"ok\": false}",
                output);
        }

        // Memory locking is fail-closed on non-Windows and a no-op on Windows.
        var locked = CanonValue.Object(setup.Env.ObjectValue.ToDictionary(
            pair => pair.Key,
            pair => pair.Key == "BUBBLE_BROKER_MEMLOCK" ? CanonValue.String("1") : pair.Value));
        (code, output) = BrokerLauncher.BrokerMainReport(locked, runtime);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(2, code);
            Assert.Equal(
                "{\"error\": \"" + BrokerPlatform.SoPeerCredUnavailable + "\", \"ok\": false}",
                output);
        }
        else
        {
            Assert.Equal(2, code);
            Assert.Equal(
                "{\"error\": \"memory locking failed; refusing to start\", \"ok\": false}",
                output);
        }
    }
}
