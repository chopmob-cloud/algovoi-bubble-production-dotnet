using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class AmphibiousQuorumTests
{
    private static Dictionary<string, Approver> RegistryFromFixture(CanonValue section)
    {
        var registry = new Dictionary<string, Approver>(StringComparer.Ordinal);
        foreach (var item in Field(section, "approvers").ArrayValue)
        {
            var approver = Approver.FromValue(item);
            registry[approver.ApproverId] = approver;
        }

        return registry;
    }

    private static HybridKeyPair KeypairFromFixture(CanonValue key) =>
        HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(key, "classical_seed")),
            Bytes.MustHexToBytes(Str(key, "pqc_seed")));

    private static CanonValue MutatePayload(CanonValue statement, string key, CanonValue value) =>
        ObjWith(statement, "payload", ObjWith(Field(statement, "payload"), key, value));

    [Fact]
    public void EvaluatesPythonApprovals()
    {
        var a = Section("amphibious_quorum");
        var registry = RegistryFromFixture(a);
        var request = Field(a, "request");
        var created = Amphibious.CreateRequest(
            Str(request, "request_id"),
            Str(request, "action_digest"),
            Field(request, "era").IntValue,
            Str(request, "nonce"));
        Assert.Equal(request, created);
        Assert.Equal(Amphibious.RequestType, Str(created, "type"));
        Assert.Equal(Amphibious.Schema, Str(created, "schema"));

        var decision = Amphibious.EvaluateQuorum(
            request,
            Field(a, "approvals"),
            registry,
            new QuorumOptions { Threshold = 2 });
        Assert.True(decision.Ok);
        Assert.Equal(Field(a, "decision"), decision.ToDict());

        var waterOnly = Arr(Field(a, "approvals").ArrayValue[0]);
        var waterDecision = Amphibious.EvaluateQuorum(
            request,
            waterOnly,
            registry,
            new QuorumOptions { Threshold = 2 });
        Assert.False(waterDecision.Ok);
        Assert.Equal(new[] { "missing_phase:air", "insufficient_domains:1<2" }, waterDecision.Reasons);
        Assert.Equal(Field(a, "water_only_decision"), waterDecision.ToDict());
        Assert.Equal(new[] { "water", "air" }, Amphibious.Phases);
    }

    [Fact]
    public void SignApprovalAndRegister()
    {
        var a = Section("amphibious_quorum");
        var registry = RegistryFromFixture(a);
        var approver = registry["water-1"];
        var keypair = KeypairFromFixture(Field(Field(a, "keys"), "water-1"));
        var request = Field(a, "request");
        var signed = Amphibious.SignApproval(approver, keypair, request);
        var fixtureApproval = Field(a, "approvals").ArrayValue[0];
        Assert.Equal(
            Field(fixtureApproval, "classical_signature"),
            Field(signed, "classical_signature"));
        Assert.Equal(Field(fixtureApproval, "payload"), Field(signed, "payload"));
        Assert.Equal(Amphibious.ApprovalType, Str(Field(signed, "payload"), "type"));
        Assert.True(ProductionCommon.VerifySignedStatement(
            signed,
            approver.Public,
            Field(request, "era").IntValue,
            ProductionCommon.ProductionSuite));

        var single = new Dictionary<string, Approver>(StringComparer.Ordinal)
        {
            [approver.ApproverId] = approver,
        };
        var decision = Amphibious.EvaluateQuorum(
            request,
            Arr(signed),
            single,
            new QuorumOptions
            {
                Threshold = 1,
                MinDomains = 1,
                RequiredPhases = new[] { approver.Phase },
            });
        Assert.True(decision.Ok);

        var wrongKey = KeypairFromFixture(Field(Field(a, "keys"), "air-1"));
        Assert.Contains(
            "does not match approver public key",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.SignApproval(approver, wrongKey, request)).Message);
        var badRequest = ObjWith(request, "nonce", StrValue("bad nonce!"));
        Assert.Contains(
            "token",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.SignApproval(approver, keypair, badRequest)).Message);

        var (registered, registeredKeypair) = Amphibious.RegisterApprover("air-9", "dom-z", "air");
        Assert.Equal("air-9", registered.ApproverId);
        Assert.Equal("dom-z", registered.Domain);
        Assert.Equal("air", registered.Phase);
        Assert.Equal(registeredKeypair.Public.ToCanon(), registered.Public.ToCanon());
        Assert.Contains(
            "phase",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.RegisterApprover("x", "dom", "fire")).Message);
        Assert.Contains(
            "approver_id",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.RegisterApprover("-bad", "dom", "air")).Message);
    }

    [Fact]
    public void EvaluationRejectionsFailClosed()
    {
        var a = Section("amphibious_quorum");
        var registry = RegistryFromFixture(a);
        var request = Field(a, "request");
        var approvals = Field(a, "approvals");
        var options = new QuorumOptions { Threshold = 2 };

        var extraRequest = ObjWith(request, "extra", Int(1));
        var decision = Amphibious.EvaluateQuorum(extraRequest, approvals, registry, options);
        Assert.Equal(new[] { "malformed_request" }, decision.Reasons);

        var floatEraRequest = ObjWith(request, "era", CanonValue.Float(5.0));
        decision = Amphibious.EvaluateQuorum(floatEraRequest, approvals, registry, options);
        Assert.Equal(new[] { "malformed_request" }, decision.Reasons);

        var duplicateList = new[] { registry["air-1"], registry["air-1"] };
        decision = Amphibious.EvaluateQuorum(request, approvals, duplicateList, options);
        Assert.Equal(new[] { "malformed_registry" }, decision.Reasons);

        decision = Amphibious.EvaluateQuorum(request, StrValue("nope"), registry, options);
        Assert.Equal(new[] { "malformed_approvals" }, decision.Reasons);
        var approvalMap = Obj(("0", approvals.ArrayValue[0]));
        decision = Amphibious.EvaluateQuorum(request, approvalMap, registry, options);
        Assert.Equal(new[] { "malformed_approvals" }, decision.Reasons);

        var stranger = MutatePayload(approvals.ArrayValue[0], "approver_id", StrValue("ghost"));
        decision = Amphibious.EvaluateQuorum(request, Arr(stranger), registry, options);
        Assert.Equal("unregistered_approver:ghost", decision.Reasons[0]);

        var approval = approvals.ArrayValue[0];
        decision = Amphibious.EvaluateQuorum(request, Arr(approval, approval), registry, options);
        Assert.Contains("duplicate_approver:water-1", decision.Reasons);

        var tampered = MutatePayload(approval, "nonce", StrValue("other"));
        decision = Amphibious.EvaluateQuorum(request, Arr(tampered), registry, options);
        Assert.Contains("invalid_approval:water-1", decision.Reasons);

        CanonValue[] badValues =
        [
            CanonValue.Null,
            StrValue("x"),
            Int(42),
            Obj(),
            Arr(),
        ];
        foreach (var bad in badValues)
        {
            var badRegistry = Obj(("w1", bad));
            decision = Amphibious.EvaluateQuorumValues(
                request,
                Arr(),
                badRegistry,
                new QuorumOptions { Threshold = 1 });
            Assert.Equal(new[] { "malformed_registry" }, decision.Reasons);
        }

        var jsonDecision = Amphibious.EvaluateQuorumValues(
            request,
            approvals,
            Field(a, "approvers"),
            options);
        Assert.True(jsonDecision.Ok);

        var sameDomainDecision = Amphibious.EvaluateQuorum(
            request,
            approvals,
            registry,
            new QuorumOptions { Threshold = 3 });
        Assert.False(sameDomainDecision.Ok);
        Assert.Contains("insufficient_domains:2<3", sameDomainDecision.Reasons);

        var badOptions = new[]
        {
            new QuorumOptions { Threshold = 0 },
            new QuorumOptions { Threshold = 2, MinDomains = 0 },
            new QuorumOptions { Threshold = 1, RequiredPhases = Array.Empty<string>() },
            new QuorumOptions { Threshold = 1, RequiredPhases = new[] { "water", "water" } },
        };
        foreach (var bad in badOptions)
        {
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.EvaluateQuorum(request, approvals, registry, bad));
        }
    }

    [Fact]
    public void FoamMarginMatchesPython()
    {
        var a = Section("amphibious_quorum");
        var options = new FoamOptions { Threshold = 0.6 };

        var okWeights = Obj(
            ("dom-a", CanonValue.Float(0.4)),
            ("dom-b", CanonValue.Float(0.35)),
            ("dom-c", CanonValue.Float(0.25)));
        var okReport = Amphibious.AssessFoamMargin(okWeights, options);
        Assert.Equal(Field(a, "foam_ok"), okReport.ToDict());
        Assert.True(okReport.Ok);
        Amphibious.AssertFoamMargin(okReport);

        var coarseWeights = Obj(
            ("dom-a", CanonValue.Float(0.7)),
            ("dom-b", CanonValue.Float(0.3)));
        var coarse = Amphibious.AssessFoamMargin(coarseWeights, options);
        Assert.Equal(Field(a, "foam_coarse"), coarse.ToDict());
        Assert.False(coarse.Ok);
        var coarseError = Assert.Throws<FoamPolicyException>(() => Amphibious.AssertFoamMargin(coarse));
        Assert.Contains("foam margin refused: thin_margin, coarsened", coarseError.Message);

        var shortWeights = Obj(
            ("dom-a", CanonValue.Float(0.2)),
            ("dom-b", CanonValue.Float(0.2)));
        var shortReport = Amphibious.AssessFoamMargin(shortWeights, options);
        Assert.Equal(Field(a, "foam_short"), shortReport.ToDict());
        Assert.Equal(new[] { "insufficient_shares" }, shortReport.Reasons);

        Assert.Throws<FoamPolicyException>(() =>
            Amphibious.AssertFoamMarginValue(Obj(("nope", BoolValue(true)))));
        Assert.Throws<FoamPolicyException>(() => Amphibious.AssertFoamMarginValue(CanonValue.Null));
        Amphibious.AssertFoamMarginValue(Field(a, "foam_ok"));

        var evenWeights = Obj(
            ("d1", Int(1)),
            ("d2", Int(1)),
            ("d3", Int(1)),
            ("d4", Int(1)),
            ("d5", Int(1)));
        var good = Amphibious.AssessFoamMargin(
            evenWeights,
            new FoamOptions
            {
                Threshold = 3.0,
                MaxDomainWeight = 0.4,
                MinMargin = 3,
                MinDomains = 4,
            });
        Assert.True(good.Ok);
        Assert.Equal(3L, good.Margin);
        Assert.Equal(3L, good.DomainsToThreshold);
        Assert.InRange(good.MaxDomainWeight, 0.2 - 1e-12, 0.2 + 1e-12);

        var fractionalWeights = Obj(
            ("d1", CanonValue.Float(0.5)),
            ("d2", CanonValue.Float(0.5)),
            ("d3", CanonValue.Float(1.0)),
            ("d4", CanonValue.Float(1.5)));
        var fractional = Amphibious.AssessFoamMargin(
            fractionalWeights,
            new FoamOptions
            {
                Threshold = 2.0,
                MaxDomainWeight = 0.5,
                MinMargin = 2,
                MinDomains = 3,
            });
        Assert.True(fractional.Ok);
        Assert.Equal(2L, fractional.Margin);
        Assert.InRange(fractional.Total, 3.5 - 1e-12, 3.5 + 1e-12);
        Assert.InRange(fractional.MaxDomainWeight, 1.5 / 3.5 - 1e-12, 1.5 / 3.5 + 1e-12);

        Assert.Contains(
            "non-empty mapping",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(Obj(), options)).Message);
        Assert.Contains(
            "threshold",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(Obj(("a", Int(1))), new FoamOptions { Threshold = 0.0 })).Message);
        Assert.Contains(
            "max_domain_weight",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(
                    Obj(("a", Int(1))),
                    new FoamOptions { Threshold = 0.5, MaxDomainWeight = 0.0 })).Message);
        Assert.Contains(
            "positive and finite",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(
                    Obj(("a", Int(0))),
                    new FoamOptions { Threshold = 0.5 })).Message);
        Assert.Contains(
            "domain",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(
                    Obj(("bad domain", Int(1))),
                    new FoamOptions { Threshold = 0.5 })).Message);
        Assert.Contains(
            "positive and finite",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(
                    Obj(("d1", CanonValue.Float(double.NaN))),
                    new FoamOptions { Threshold = 1.0 })).Message);
        Assert.Contains(
            "positive and finite",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(
                    Obj(("d1", BoolValue(true))),
                    new FoamOptions { Threshold = 1.0 })).Message);
        Assert.Contains(
            "total domain weight",
            Assert.Throws<AmphibiousException>(() =>
                Amphibious.AssessFoamMargin(
                    Obj(
                        ("d1", CanonValue.Float(1e308)),
                        ("d2", CanonValue.Float(1e308))),
                    new FoamOptions
                    {
                        Threshold = 1e308,
                        MaxDomainWeight = 0.4,
                        MinMargin = 1,
                        MinDomains = 2,
                    })).Message);
    }
}
