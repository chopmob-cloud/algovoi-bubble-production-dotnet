using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class EraProductionFlowTests
{
    private static CanonValue ProfileFromFixture() =>
        Field(Section("production_profile"), "profile");

    private static ReferenceCustodian SandboxCustodian() =>
        new(new ReferenceCustodianOptions { AllowInsecureSandbox = true });

    [Fact]
    public void MatchesPython()
    {
        var fx = Section("era_production_flow");
        var profile = ProfileFromFixture();
        var report = EraProductionFlow.RunEraFlow(profile);
        Assert.Equal(Field(fx, "report"), report.ToDict());
        Assert.True(report.Ok);
        Assert.Equal(23, report.Checks.Count);
        Assert.Equal(1L, report.InitialEra);
        Assert.Equal(2L, report.RotatedEra);
        Assert.Equal(0L, report.InitialGeneration);
        Assert.Equal(1L, report.RotatedGeneration);
        Assert.Equal(3L, report.Threshold);
        Assert.Equal(3L, report.Shares);
        Assert.Empty(report.ProfileRefusals);
        EraProductionFlow.AssertEraFlow(report);
        EraProductionFlow.AssertEraFlowValue(report.ToDict());
    }

    [Fact]
    public void InputRefusals()
    {
        var fx = Section("era_production_flow");
        var errors = Field(fx, "errors");
        var profile = ProfileFromFixture();

        Assert.Equal(
            Str(errors, "empty_habitat"),
            Assert.Throws<EraFlowException>(() =>
                EraProductionFlow.RunEraFlow(
                    profile,
                    new EraFlowOptions { Habitat = [] })).Message);
        Assert.Equal(
            Str(errors, "empty_payload"),
            Assert.Throws<EraFlowException>(() =>
                EraProductionFlow.RunEraFlow(
                    profile,
                    new EraFlowOptions { Payload = [] })).Message);
        Assert.Equal(
            Str(errors, "era_zero"),
            Assert.Throws<EraFlowException>(() =>
                EraProductionFlow.RunEraFlow(
                    profile,
                    new EraFlowOptions { Era = 0 })).Message);

        var low = ObjWith(
            profile,
            "threshold",
            Obj(("k", Int(1)), ("n", Int(2)), ("min_domains", Int(1))));
        Assert.Equal(
            Str(errors, "threshold_below_two"),
            Assert.Throws<EraFlowException>(() => EraProductionFlow.RunEraFlow(low)).Message);

        var refused = ObjWith(
            profile,
            "audit",
            ObjWith(Field(profile, "audit"), "reachable", BoolValue(false)));
        var refusedError = Assert.Throws<EraFlowException>(() =>
            EraProductionFlow.RunEraFlow(refused));
        Assert.StartsWith("production profile refused: ", refusedError.Message);
        Assert.Contains("audit_unreachable", refusedError.Message);

        var malformed = ObjWith(profile, "extra", Int(1));
        var malformedError = Assert.Throws<EraFlowException>(() =>
            EraProductionFlow.RunEraFlow(malformed));
        Assert.StartsWith("production profile refused: profile must have exactly", malformedError.Message);

        var eraError = Assert.Throws<EraFlowException>(() =>
            EraProductionFlow.RunEraFlow(profile, new EraFlowOptions { Era = 100_001 }));
        Assert.Contains("era exceeds supported maximum", eraError.Message);

        var typed = ProductionProfile.FromValue(profile);
        var withoutProviders = typed with { Providers = [] };
        Assert.Equal(
            "production profile refused: providers must be a non-empty bounded list",
            Assert.Throws<EraFlowException>(() =>
                EraProductionFlow.RunEraFlow(withoutProviders)).Message);
    }

    [Fact]
    public void AssertFailsClosed()
    {
        var fx = Section("era_production_flow");
        var errors = Field(fx, "errors");
        var profile = ProfileFromFixture();
        Assert.Equal(
            Str(errors, "assert_invalid"),
            Assert.Throws<EraFlowException>(() =>
                EraProductionFlow.AssertEraFlowValue(CanonValue.Null)).Message);

        var report = EraProductionFlow.RunEraFlow(profile, new EraFlowOptions { Era = 2 });
        Assert.True(report.Ok);
        Assert.Equal(2L, report.InitialEra);
        Assert.Equal(3L, report.RotatedEra);

        var broken = ObjWith(report.ToDict(), "ok", BoolValue(false));
        var checks = Field(broken, "checks");
        var first = ArraySet(checks, 0, ObjWith(checks.ArrayValue[0], "ok", BoolValue(false)));
        broken = ObjWith(broken, "checks", first);
        var valueError = Assert.Throws<EraFlowException>(() =>
            EraProductionFlow.AssertEraFlowValue(broken));
        Assert.Contains("ERA production flow refused: production_profile_ready", valueError.Message);

        var brokenChecks = report.Checks
            .Select((check, index) => index == 0 ? check with { Ok = false } : check)
            .ToList();
        var typedBroken = new EraFlowReport(
            false,
            brokenChecks,
            report.InitialGeneration,
            report.RotatedGeneration,
            report.InitialEra,
            report.RotatedEra,
            report.Threshold,
            report.Shares,
            report.ProfileRefusals);
        Assert.Throws<EraFlowException>(() => EraProductionFlow.AssertEraFlow(typedBroken));
    }

    [Fact]
    public void TerminalCustodianPath()
    {
        var fx = Section("era_production_flow");
        var profile = ProfileFromFixture();
        var report = EraProductionFlow.RunEraFlow(
            profile,
            new EraFlowOptions { TerminalCustodian = SandboxCustodian() });
        Assert.True(report.Ok);
        Assert.Equal(26, report.Checks.Count);
        foreach (var name in new[]
                 {
                     "terminal_era_custodian_round_trip",
                     "terminal_era_destroy_refused",
                     "terminal_era_backup_cannot_resurrect",
                 })
        {
            var check = report.Checks.FirstOrDefault(item => item.Name == name);
            Assert.NotNull(check);
            Assert.True(check!.Ok, $"terminal check {name} failed");
        }

        EraProductionFlow.AssertEraFlow(report);

        var error = Assert.Throws<EraFlowException>(() =>
            EraProductionFlow.RunEraFlow(
                profile,
                new EraFlowOptions { TerminalCustodian = new NoCapCustodian() }));
        Assert.Contains("terminal era flow refused", error.Message);
    }

    [Fact]
    public void ThreeOfFiveAndCustomInputs()
    {
        var fx = Section("era_production_flow");
        var profile = ProfileFromFixture();
        var map = ObjWith(
            profile,
            "threshold",
            Obj(("k", Int(3)), ("n", Int(5)), ("min_domains", Int(3))));
        var providers = Field(map, "providers").ArrayValue.ToList();
        var baseProvider = providers[0];
        foreach (var id in new[] { "p4", "p5" })
        {
            providers.Add(ObjWith(baseProvider, "id", StrValue(id)));
        }

        map = ObjWith(map, "providers", Arr(providers.ToArray()));
        var report = EraProductionFlow.RunEraFlow(
            map,
            new EraFlowOptions
            {
                Habitat = Bytes.Utf8("five-share-habitat"),
                Payload = Bytes.Utf8("five share payload"),
                Era = 7,
            });
        Assert.True(report.Ok);
        Assert.Equal(23, report.Checks.Count);
        Assert.Equal(7L, report.InitialEra);
        Assert.Equal(8L, report.RotatedEra);
        Assert.Equal(3L, report.Threshold);
        Assert.Equal(5, report.Shares);
        EraProductionFlow.AssertEraFlow(report);
    }

    private sealed class NoCapCustodian : EraDestroyCustodian
    {
        public IReadOnlyList<string> Capabilities() => [];

        public void Create(byte[] storeId, long era) =>
            throw new EraDestroyException(EraDestroyErrorKind.Unsupported, "not supported");

        public byte[] Seal(byte[] storeId, long era, byte[] plaintext, long epoch, byte[] habitat) =>
            throw new EraDestroyException(EraDestroyErrorKind.Unsupported, "not supported");

        public byte[] Open(byte[] storeId, long era, byte[] blob, long epoch, byte[] habitat) =>
            throw new EraDestroyException(EraDestroyErrorKind.Unsupported, "not supported");

        public bool Destroy(byte[] storeId, long era) =>
            throw new EraDestroyException(EraDestroyErrorKind.Unsupported, "not supported");

        public string Status(byte[] storeId, long era) =>
            throw new EraDestroyException(EraDestroyErrorKind.Unsupported, "not supported");

        public void Close()
        {
        }
    }
}