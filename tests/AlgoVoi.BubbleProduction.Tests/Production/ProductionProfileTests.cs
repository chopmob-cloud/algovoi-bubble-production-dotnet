using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class ProductionProfileTests
{
    private static void AssertPolicy(ProductionPolicyException error, string name)
    {
        Assert.False(string.IsNullOrEmpty(error.Message), $"{name}: empty policy error message");
    }

    private static void AssertMutatedPolicy(
        CanonValue profileMap,
        CanonValue topologyMap,
        string name,
        Func<CanonValue, CanonValue>? mutateProfile = null,
        Func<CanonValue, CanonValue>? mutateTopology = null)
    {
        var profile = mutateProfile is null ? profileMap : mutateProfile(profileMap);
        var topology = mutateTopology is null ? topologyMap : mutateTopology(topologyMap);
        var error = Assert.Throws<ProductionPolicyException>(() =>
            ProductionProfileValidator.ValidateValues(profile, topology));
        AssertPolicy(error, name);
    }

    [Fact]
    public void ScenariosMatchPython()
    {
        var p = Section("production_profile");
        var scenarios = Field(p, "scenarios");
        foreach (var pair in scenarios.ObjectValue)
        {
            var name = pair.Key;
            var scenario = pair.Value;
            var profile = Field(scenario, "profile");
            var topology = Field(scenario, "topology");
            var report = ProductionProfileValidator.ValidateValues(profile, topology);
            var wantOk = Bool(scenario, "ok");
            var wantRefusals = Strings(Field(scenario, "refusals"));
            Assert.True(wantOk == report.Ok, $"{name}: ok mismatch (refusals {string.Join(",", report.Refusals)})");
            Assert.Equal(wantRefusals, report.Refusals.ToArray());
            for (var i = 1; i < report.Refusals.Count; i++)
            {
                Assert.True(
                    string.CompareOrdinal(report.Refusals[i - 1], report.Refusals[i]) <= 0,
                    $"{name}: refusals not sorted");
            }

            var again = ProductionProfileValidator.ValidateValues(profile, topology);
            Assert.Equal(report.Refusals.ToArray(), again.Refusals.ToArray());
            Assert.Equal(report.Ok, again.Ok);
        }

        var profileMap = Field(p, "profile");
        var topologyMap = Field(p, "topology");
        var baseReport = ProductionProfileValidator.ValidateValues(profileMap, topologyMap);
        var expected = CanonValue.Object(
            ("ok", CanonValue.Bool(true)),
            ("refusals", CanonValue.Array()));
        Assert.Equal(Canon.Dumps(expected), Canon.Dumps(baseReport.ToDict()));
    }

    [Fact]
    public void CoercionAndOverrides()
    {
        var p = Section("production_profile");
        var profileMap = Field(p, "profile");
        var topologyMap = Field(p, "topology");
        var parsedProfile = ProductionProfile.FromMapping(profileMap);
        var parsedTopology = Topology.FromMapping(topologyMap);
        var report = ProductionProfileValidator.Validate(parsedProfile, parsedTopology);
        Assert.True(report.Ok && report.Refusals.Count == 0);

        var broker = ProfileBrokerConfig.FromMapping(Field(profileMap, "broker"));
        var deployment = ProfileDeploymentConfig.FromMapping(Field(profileMap, "deployment"));
        report = ProductionProfileValidator.Validate(parsedProfile, parsedTopology, broker, deployment);
        Assert.True(report.Ok && report.Refusals.Count == 0);

        var badBroker = ObjWith(Field(profileMap, "broker"), "host", StrValue("h1"));
        report = ProductionProfileValidator.ValidateValues(profileMap, topologyMap, badBroker);
        Assert.True(
            Contains(report.Refusals, "broker_on_custodian_host:h1"),
            $"missing broker refusal: {string.Join(",", report.Refusals)}");

        var badDeployment = ObjWith(Field(profileMap, "deployment"), "platform", StrValue("windows"));
        report = ProductionProfileValidator.ValidateValues(
            profileMap,
            topologyMap,
            null,
            badDeployment);
        Assert.True(
            Contains(report.Refusals, "unsupported_platform"),
            $"missing platform refusal: {string.Join(",", report.Refusals)}");

        var brokerError = Assert.Throws<ProductionPolicyException>(() =>
            ProfileBrokerConfig.FromValue(CanonValue.Null));
        Assert.Equal("broker must be a mapping", brokerError.Message);
        var deploymentError = Assert.Throws<ProductionPolicyException>(() =>
            ProfileDeploymentConfig.FromValue(CanonValue.Null));
        Assert.Equal("deployment must be a mapping", deploymentError.Message);
        var profileError = Assert.Throws<ProductionPolicyException>(() =>
            ProductionProfile.FromValue(CanonValue.Null));
        Assert.Equal("profile must be a mapping", profileError.Message);
        var topologyError = Assert.Throws<ProductionPolicyException>(() =>
            Topology.FromValue(CanonValue.Null));
        Assert.Equal("topology must be a mapping", topologyError.Message);
    }

    [Fact]
    public void AssertMessage()
    {
        var p = Section("production_profile");
        var scenario = Field(Field(p, "scenarios"), "audit_unreachable");
        var error = Assert.Throws<ProductionPolicyException>(() =>
            ProductionProfileValidator.AssertReadyValues(
                Field(scenario, "profile"),
                Field(scenario, "topology")));
        Assert.Equal(Str(p, "assert_message_example"), error.Message);
        foreach (var refusal in Strings(Field(scenario, "refusals")))
        {
            Assert.Contains(refusal, error.Message);
        }

        ProductionProfileValidator.AssertReadyValues(Field(p, "profile"), Field(p, "topology"));
        var parsedProfile = ProductionProfile.FromMapping(Field(p, "profile"));
        var parsedTopology = Topology.FromMapping(Field(p, "topology"));
        ProductionProfileValidator.AssertReady(parsedProfile, parsedTopology);
    }

    [Fact]
    public void MalformedInputs()
    {
        var p = Section("production_profile");
        var profileMap = Field(p, "profile");
        var topologyMap = Field(p, "topology");

        var profileMutations = new (string Name, Func<CanonValue, CanonValue> Mutate)[]
        {
            ("unexpected", profile => ObjWith(profile, "unexpected", Int(1))),
            ("schema", profile => ObjWith(profile, "schema", StrValue("wrong"))),
            ("schema missing", profile => ObjWithout(profile, "schema")),
            ("version bool", profile => ObjWith(profile, "version", BoolValue(true))),
            ("version float", profile => ObjWith(profile, "version", CanonValue.Float(1.0))),
            ("threshold extra", profile => WithNested(profile, "threshold", t => ObjWith(t, "extra", Int(1)))),
            ("threshold k 0", profile => WithNested(profile, "threshold", t => ObjWith(t, "k", Int(0)))),
            ("threshold k 4", profile => WithNested(profile, "threshold", t => ObjWith(t, "k", Int(4)))),
            ("threshold k float", profile => WithNested(profile, "threshold", t => ObjWith(t, "k", CanonValue.Float(3.0)))),
            ("threshold n 65", profile => WithNested(profile, "threshold", t => ObjWith(t, "n", Int(65)))),
            ("threshold k bool", profile => WithNested(profile, "threshold", t => ObjWith(t, "k", BoolValue(true)))),
            ("caller too long", profile => WithNested(profile, "broker", b =>
                ObjWith(b, "caller_allowlist", Arr(StrValue(new string('x', 65)))))),
            ("broker extra", profile => WithNested(profile, "broker", b =>
                ObjWith(b, "extra", StrValue("x")))),
            ("empty providers", profile => ObjWith(profile, "providers", Arr())),
        };
        foreach (var (name, mutate) in profileMutations)
        {
            AssertMutatedPolicy(
                profileMap,
                topologyMap,
                name,
                mutateProfile: mutate);
        }

        var topologyMutations = new (string Name, Func<CanonValue, CanonValue> Mutate)[]
        {
            ("version 0", topology => WithFirstEnvelope(topology, e => ObjWith(e, "version", Int(0)))),
            ("kdf md5", topology => WithFirstEnvelope(topology, e => ObjWith(e, "kdf", StrValue("md5")))),
            ("kdf floor", topology => WithFirstEnvelope(topology, e => ObjWith(e, "kdf_floor", Int(22)))),
            ("kdf floor float", topology => WithFirstEnvelope(topology, e =>
                ObjWith(e, "kdf_floor", CanonValue.Float(19.0)))),
            ("kdf ceiling", topology => WithFirstEnvelope(topology, e =>
                ObjWith(e, "kdf_ceiling", Int(10_000_001)))),
            ("salt short", topology => WithFirstEnvelope(topology, e =>
                ObjWith(e, "salt", StrValue(new string('1', 62))))),
            ("nonce short", topology => WithFirstEnvelope(topology, e =>
                ObjWith(e, "nonce", StrValue(new string('a', 22))))),
            ("salt uppercase", topology => WithFirstEnvelope(topology, e =>
                ObjWith(e, "salt", StrValue(new string('A', 64))))),
        };
        foreach (var (name, mutate) in topologyMutations)
        {
            AssertMutatedPolicy(
                profileMap,
                topologyMap,
                name,
                mutateTopology: mutate);
        }

        foreach (var badPath in new[] { "relative/key", "/etc/../key", "/etc//key" })
        {
            var path = badPath;
            AssertMutatedPolicy(
                profileMap,
                topologyMap,
                $"file path {path}",
                mutateProfile: profile => WithNested(profile, "files", files =>
                    ArraySet(files, 0, ObjWith(files.ArrayValue[0], "path", StrValue(path)))));
        }

        AssertMutatedPolicy(
            profileMap,
            topologyMap,
            "duplicate file",
            mutateProfile: profile => WithNested(profile, "files", files =>
                ArrayAppend(files, files.ArrayValue[0])));

        foreach (var mode in new[]
                 {
                     CanonValue.Array(),
                     CanonValue.Object(),
                     CanonValue.Array(StrValue("production")),
                 })
        {
            var modeValue = mode;
            AssertMutatedPolicy(
                profileMap,
                topologyMap,
                "deployment mode",
                mutateProfile: profile => WithNested(profile, "deployment", d =>
                    ObjWith(d, "mode", modeValue)));
        }

        foreach (var badKey in new[]
                 {
                     "   ",
                     "\n",
                     "a\0b",
                     new string('x', 65),
                 })
        {
            var keyValue = badKey;
            AssertMutatedPolicy(
                profileMap,
                topologyMap,
                $"anchor key {keyValue}",
                mutateProfile: profile => WithNested(profile, "anchor", a =>
                    ObjWith(a, "key_id", StrValue(keyValue))));
        }

        AssertMutatedPolicy(
            profileMap,
            topologyMap,
            "duplicate optional controls",
            mutateProfile: profile => ObjWith(profile, "optional_controls",
                Arr(StrValue("tpm"), StrValue("tpm"))));
        AssertMutatedPolicy(
            profileMap,
            topologyMap,
            "optional controls string",
            mutateProfile: profile => ObjWith(profile, "optional_controls", StrValue("tpm")));
        AssertMutatedPolicy(
            profileMap,
            topologyMap,
            "optional control non-string",
            mutateProfile: profile => ObjWith(profile, "optional_controls", Arr(Int(1))));
        AssertMutatedPolicy(
            profileMap,
            topologyMap,
            "verifier without hardware",
            mutateProfile: profile => WithNested(profile, "providers", providers =>
                ArraySet(providers, 0, ObjWith(
                    providers.ArrayValue[0],
                    "hardware_verifier",
                    StrValue("attestor-without-hardware")))));

        var schemaError = Assert.Throws<ProductionPolicyException>(() =>
            ProductionProfileValidator.ValidateValues(
                ObjWith(profileMap, "schema", StrValue("wrong")),
                topologyMap));
        Assert.Equal("profile schema is not supported", schemaError.Message);
    }

    [Fact]
    public void OptionalControls()
    {
        var p = Section("production_profile");
        var topologyMap = Field(p, "topology");
        var profile = ObjWith(
            Field(p, "profile"),
            "optional_controls",
            Arr(StrValue("os_keystore"), StrValue("tpm")));
        var report = ProductionProfileValidator.ValidateValues(profile, topologyMap);
        Assert.True(report.Ok && report.Refusals.Count == 0);
        var parsed = ProductionProfile.FromMapping(profile);
        Assert.Equal(new[] { "os_keystore", "tpm" }, parsed.OptionalControls.ToArray());
    }

    [Fact]
    public void EndpointShapes()
    {
        var p = Section("production_profile");
        var profileMap = Field(p, "profile");
        var topologyMap = Field(p, "topology");
        ProductionReport AuditReport(string sink)
        {
            var profile = WithNested(profileMap, "audit", audit =>
                ObjWith(audit, "sink", StrValue(sink)));
            return ProductionProfileValidator.ValidateValues(profile, topologyMap);
        }

        foreach (var badSink in new[]
                 {
                     "https://",
                     "tls://",
                     "https:///path",
                     "unix://relative",
                     "unix:///",
                     "tls://[::1",
                 })
        {
            var report = AuditReport(badSink);
            Assert.False(report.Ok, $"sink {badSink} should be refused");
            Assert.True(
                Contains(report.Refusals, "audit_sink_invalid"),
                $"sink {badSink} refusals missing audit_sink_invalid: {string.Join(",", report.Refusals)}");
        }

        foreach (var goodSink in new[]
                 {
                     "unix:///run/audit.sock",
                     "tls://audit.example:8443/sink",
                     "tls://[::1]:8443/sink",
                 })
        {
            var report = AuditReport(goodSink);
            Assert.True(report.Ok, $"sink {goodSink} refused: {string.Join(",", report.Refusals)}");
        }
    }

    private static (int Code, CanonValue Payload, string Text) RunCli(string[] argv)
    {
        using var writer = new StringWriter();
        var code = ProductionProfileCli.Run(argv, writer);
        var text = writer.ToString();
        var payload = Canon.Loads(text);
        return (code, payload, text);
    }

    private static bool ContainsRefusal(CanonValue payload, string needle) =>
        Strings(Field(payload, "refusals"))
            .Any(item => item.Contains(needle, StringComparison.Ordinal));

    [Fact]
    public void Cli()
    {
        var p = Section("production_profile");
        var profileMap = Field(p, "profile");
        var topologyMap = Field(p, "topology");
        using var temp = new Fixtures.TempDirectory();
        var profileFile = temp.Join("profile.json");
        var topologyFile = temp.Join("topology.json");
        File.WriteAllText(profileFile, Canon.Dumps(profileMap));
        File.WriteAllText(topologyFile, Canon.Dumps(topologyMap));
        var argv = new[]
        {
            "--profile", profileFile,
            "--topology", topologyFile,
            "--json",
        };

        var (code, payload, _) = RunCli(argv);
        Assert.True(code == 0, $"valid CLI run payload: {Canon.Dumps(payload)}");
        Assert.True(Bool(payload, "ok"));
        Assert.Empty(Strings(Field(payload, "refusals")));

        var badProfile = WithNested(profileMap, "audit", audit =>
            ObjWith(audit, "reachable", BoolValue(false)));
        File.WriteAllText(profileFile, Canon.Dumps(badProfile));
        (code, payload, _) = RunCli(argv);
        Assert.True(code == 1, $"refused CLI run payload: {Canon.Dumps(payload)}");
        Assert.False(Bool(payload, "ok"));
        Assert.True(ContainsRefusal(payload, "audit_unreachable"));

        File.WriteAllText(profileFile, "{not json");
        (code, payload, _) = RunCli(argv);
        Assert.True(code == 2, $"bad JSON CLI run payload: {Canon.Dumps(payload)}");
        Assert.False(Bool(payload, "ok"));
        Assert.NotEmpty(Strings(Field(payload, "refusals")));

        var encodedProfile = Canon.Dumps(profileMap);
        const string marker = "\"schema\": \"bubble-production-profile-v1\"";
        var markerIndex = encodedProfile.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(markerIndex >= 0, "schema marker missing");
        var insertAt = markerIndex + marker.Length;
        var duplicate = encodedProfile[..insertAt] +
            ",\"schema\": \"bubble-production-profile-v1\"" +
            encodedProfile[insertAt..];
        Assert.NotEqual(encodedProfile, duplicate);
        File.WriteAllText(profileFile, duplicate);
        (code, payload, _) = RunCli(argv);
        Assert.True(code == 2, $"duplicate key CLI run payload: {Canon.Dumps(payload)}");
        Assert.False(Bool(payload, "ok"));
        Assert.True(ContainsRefusal(payload, "duplicate JSON key"));

        (code, payload, _) = RunCli(["--json"]);
        Assert.Equal(2, code);
        Assert.False(Bool(payload, "ok"));
        (code, payload, _) = RunCli(["--json", "--profile"]);
        Assert.Equal(2, code);
        Assert.True(ContainsRefusal(payload, "--profile requires a value"));

        File.WriteAllText(profileFile, Canon.Dumps(profileMap));
        var textArgv = new[]
        {
            "--profile", profileFile,
            "--topology", topologyFile,
        };
        using (var writer = new StringWriter())
        {
            code = ProductionProfileCli.Run(textArgv, writer);
            Assert.Equal(0, code);
            Assert.Equal("production profile ready\n", writer.ToString());
        }

        File.WriteAllText(profileFile, "{not json");
        using (var writer = new StringWriter())
        {
            code = ProductionProfileCli.Run(textArgv, writer);
            Assert.Equal(2, code);
            var text = writer.ToString();
            Assert.StartsWith("production profile refused: ", text);
            Assert.EndsWith("\n", text);
        }
    }
}
