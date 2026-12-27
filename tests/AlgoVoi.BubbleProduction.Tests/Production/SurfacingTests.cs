using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class SurfacingTests
{
    private static HybridKeyPair KeypairFromFixture(CanonValue key) =>
        HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(key, "classical_seed")),
            Bytes.MustHexToBytes(Str(key, "pqc_seed")));

    private static CanonValue MutatePayload(CanonValue statement, string key, CanonValue value) =>
        ObjWith(statement, "payload", ObjWith(Field(statement, "payload"), key, value));

    private static CanonValue OkAnchor(string digest) =>
        Obj(("digest", StrValue(digest)), ("anchor_id", StrValue("a")));

    private static string SubmitOk(SurfacingMonitor monitor, CanonValue record) =>
        monitor.Submit(record, OkAnchor);

    private static SurfacingMonitor MonitorWith(Custodian custodian) =>
        new(new[] { custodian }, requireAnchor: true);

    [Fact]
    public void MonitorAcceptsPythonRecord()
    {
        var s = Section("surfacing");
        var custodian = Custodian.FromValue(Field(s, "custodian"));
        var monitor = MonitorWith(custodian);
        var seen = new List<string>();
        var digest = monitor.Submit(Field(s, "record"), anchorDigest =>
        {
            seen.Add(anchorDigest);
            return OkAnchor(anchorDigest);
        });
        Assert.Equal(Str(s, "digest"), digest);
        Assert.Equal(Strings(Field(s, "anchor_calls")), seen);

        var report = monitor.Evaluate(5);
        Assert.True(report.Ok);
        Assert.False(report.RequiresRotation);
        Assert.False(report.SharesDestroyed);
        Assert.True(report.DestructionIndependent);
        Assert.Equal(Strings(Field(Field(s, "report"), "surfaced")), report.Surfaced);
        Assert.Equal(Field(s, "report"), report.ToDict());

        var later = monitor.Evaluate(6);
        Assert.False(later.Ok);
        Assert.True(later.RequiresRotation);
        Assert.False(later.SharesDestroyed);
        Assert.True(later.DestructionIndependent);
        Assert.Equal(Field(s, "report_later"), later.ToDict());
    }

    [Fact]
    public void CounterStrictAndAnchorBinding()
    {
        var s = Section("surfacing");
        var custodian = Custodian.FromValue(Field(s, "custodian"));
        var monitor = MonitorWith(custodian);
        SubmitOk(monitor, Field(s, "record"));
        Assert.Contains(
            "strictly increasing",
            Assert.Throws<SurfacingException>(() => SubmitOk(monitor, Field(s, "record"))).Message);
        var second = SubmitOk(monitor, Field(s, "record2"));
        Assert.NotEqual(Str(s, "digest"), second);
        Assert.Contains(
            "strictly increasing",
            Assert.Throws<SurfacingException>(() => SubmitOk(monitor, Field(s, "record2"))).Message);

        var breaking = MonitorWith(custodian);
        Assert.Contains(
            "external anchor is required",
            Assert.Throws<SurfacingException>(() => breaking.Submit(Field(s, "record"), null)).Message);
        Assert.Contains(
            "anchor receipt must be a mapping",
            Assert.Throws<SurfacingException>(() =>
                breaking.Submit(Field(s, "record"), _ => StrValue("nope"))).Message);
        Assert.Contains(
            "does not bind this record",
            Assert.Throws<SurfacingException>(() =>
                breaking.Submit(
                    Field(s, "record"),
                    _ => Obj(
                        ("digest", StrValue(new string('0', 64))),
                        ("anchor_id", StrValue("a"))))).Message);
        Assert.Contains(
            "must identify its anchor",
            Assert.Throws<SurfacingException>(() =>
                breaking.Submit(
                    Field(s, "record"),
                    digest => Obj(
                        ("digest", StrValue(digest)),
                        ("anchor_id", StrValue("  "))))).Message);
        Assert.Contains(
            "anchor failed",
            Assert.Throws<SurfacingException>(() =>
                breaking.Submit(
                    Field(s, "record"),
                    _ => throw new InvalidOperationException("down"))).Message);

        var relaxed = new SurfacingMonitor(new[] { custodian }, requireAnchor: false);
        var digest = relaxed.Submit(Field(s, "record"), null);
        Assert.Equal(Str(s, "digest"), digest);
    }

    [Fact]
    public void MalformedRecordsAndRegistriesFailClosed()
    {
        var s = Section("surfacing");
        var custodian = Custodian.FromValue(Field(s, "custodian"));
        var monitor = MonitorWith(custodian);
        var record = Field(s, "record");

        Assert.Contains(
            "signed statement",
            Assert.Throws<SurfacingException>(() => monitor.Submit(StrValue("nope"), null)).Message);
        Assert.Contains(
            "malformed surfacing record payload",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "extra", Int(1)))).Message);
        Assert.Contains(
            "unregistered custodian",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "custodian_id", StrValue("other")))).Message);
        Assert.Contains(
            "era must be",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "era", Int(0)))).Message);
        Assert.Contains(
            "wrong surfacing schema or type",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "type", StrValue("x")))).Message);
        Assert.Contains(
            "does not match registered custodian",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "domain", StrValue("dom-b")))).Message);
        Assert.Contains(
            "surfacing signature is invalid",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "counter", Int(2)))).Message);
        Assert.Contains(
            "era must be an integer >= 1",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "era", CanonValue.Float(5.0)))).Message);
        Assert.Contains(
            "counter must be an integer >= 1",
            Assert.Throws<SurfacingException>(() =>
                SubmitOk(monitor, MutatePayload(record, "counter", CanonValue.Float(1.0)))).Message);
        Assert.Contains(
            "era must be",
            Assert.Throws<SurfacingException>(() => monitor.Evaluate(0)).Message);

        Assert.Contains(
            "must not be empty",
            Assert.Throws<SurfacingException>(() =>
                new SurfacingMonitor(Array.Empty<Custodian>(), true)).Message);
        Assert.Contains(
            "mapping or iterable",
            Assert.Throws<SurfacingException>(() =>
                SurfacingMonitor.FromCanonRegistry(StrValue("x"), true)).Message);
        Assert.Contains(
            "duplicate custodian: cust-1",
            Assert.Throws<SurfacingException>(() =>
                new SurfacingMonitor(new[] { custodian, custodian }, true)).Message);
        var otherSamePublic = new Custodian(
            "cust-2",
            "dom-b",
            custodian.ShareCommitment,
            custodian.Public);
        Assert.Contains(
            "duplicate custodian public key across registry entries",
            Assert.Throws<SurfacingException>(() =>
                new SurfacingMonitor(new[] { custodian, otherSamePublic }, true)).Message);
        var (freshSameDomain, _) = Surfacing.RegisterCustodian(
            "cust-3",
            custodian.Domain,
            new string('a', 64));
        Assert.Contains(
            "duplicate custodian domain",
            Assert.Throws<SurfacingException>(() =>
                new SurfacingMonitor(new[] { custodian, freshSameDomain }, true)).Message);
        var badMap = new Dictionary<string, Custodian>(StringComparer.Ordinal)
        {
            ["k"] = custodian,
        };
        Assert.Contains(
            "registry keys must match",
            Assert.Throws<SurfacingException>(() =>
                new SurfacingMonitor(badMap, true)).Message);
        var badEntries = Arr(Obj(("not", StrValue("custodian"))));
        Assert.Contains(
            "Custodian objects",
            Assert.Throws<SurfacingException>(() =>
                SurfacingMonitor.FromCanonRegistry(badEntries, true)).Message);
        var validJson = Arr(Field(s, "custodian"));
        Assert.NotNull(SurfacingMonitor.FromCanonRegistry(validJson, true));
    }

    [Fact]
    public void RecordsAndBurstReceiptsMatchPython()
    {
        var s = Section("surfacing");
        var custodian = Custodian.FromValue(Field(s, "custodian"));
        var keypair = KeypairFromFixture(Field(s, "key"));
        Assert.Equal(Field(Field(s, "custodian"), "public"), keypair.Public.ToCanon());
        var fixtureRecord = Field(s, "record");
        var fixturePayload = Field(fixtureRecord, "payload");

        var record = Surfacing.MakeSurfacingRecord(custodian, keypair, 5, 1);
        Assert.Equal(
            Field(fixtureRecord, "classical_signature"),
            Field(record, "classical_signature"));
        Assert.Equal(fixturePayload, Field(record, "payload"));
        Assert.True(Surfacing.VerifySurfacingRecord(fixtureRecord, custodian));
        Assert.True(Surfacing.VerifySurfacingRecord(record, custodian));
        var (_, otherKeypair) = Surfacing.RegisterCustodian(
            "cust-9",
            "dom-9",
            new string('c', 64));
        var otherCustodian = new Custodian(
            "cust-9",
            "dom-9",
            new string('c', 64),
            otherKeypair.Public);
        Assert.False(Surfacing.VerifySurfacingRecord(record, otherCustodian));

        var fixtureBurst = Field(s, "burst");
        var burst = Surfacing.MakeBurstReceipt(custodian, keypair, 5, 2, "authority ended");
        Assert.Equal(
            Field(fixtureBurst, "classical_signature"),
            Field(burst, "classical_signature"));
        Assert.Equal(Field(fixtureBurst, "payload"), Field(burst, "payload"));
        Assert.True(Surfacing.VerifyBurstReceipt(fixtureBurst, custodian));
        Assert.True(Surfacing.VerifyBurstReceipt(fixtureBurst, custodian, 5));
        Assert.False(Surfacing.VerifyBurstReceipt(fixtureBurst, custodian, 4));
        Assert.True(Surfacing.VerifyBurstReceipt(burst, custodian));
        var tampered = MutatePayload(fixtureBurst, "reason", StrValue("x"));
        Assert.False(Surfacing.VerifyBurstReceipt(tampered, custodian));
        Assert.False(Surfacing.VerifyBurstReceipt(fixtureBurst, otherCustodian));
        Assert.False(Surfacing.VerifyBurstReceipt(StrValue("x"), custodian));

        var forgedPayload = ObjWith(
            ObjWith(
                ObjWith(fixturePayload, "type", StrValue(Surfacing.BurstType)),
                "last_counter",
                Int(2)),
            "reason",
            StrValue(string.Empty));
        var forged = ProductionCommon.SignPayload(
            keypair,
            forgedPayload,
            5,
            ProductionCommon.ProductionSuite);
        Assert.False(Surfacing.VerifyBurstReceipt(forged, custodian));

        Assert.Contains(
            "era must be",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.MakeSurfacingRecord(custodian, keypair, 0, 1)).Message);
        Assert.Contains(
            "counter must be",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.MakeSurfacingRecord(custodian, keypair, 1, 0)).Message);
        Assert.Contains(
            "last_counter must be",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.MakeBurstReceipt(custodian, keypair, 1, -1, "x")).Message);
        Assert.Contains(
            "reason must be",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.MakeBurstReceipt(custodian, keypair, 1, 1, " ")).Message);
        Assert.Contains(
            "reason must be",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.MakeBurstReceipt(custodian, keypair, 1, 1, new string('x', 257))).Message);
        Assert.NotNull(Surfacing.MakeBurstReceipt(custodian, keypair, 1, 0, "x"));
        var fresh = HybridKeyPair.Generate();
        Assert.Contains(
            "does not match custodian",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.MakeSurfacingRecord(custodian, fresh, 1, 1)).Message);

        var commitment = new string('e', 64);
        var (registered, registeredKeypair) = Surfacing.RegisterCustodian(
            "cust-new",
            "dom-new",
            commitment);
        Assert.Equal("cust-new", registered.CustodianId);
        Assert.Equal("dom-new", registered.Domain);
        Assert.Equal(registeredKeypair.Public.ToCanon(), registered.Public.ToCanon());
        Assert.Contains(
            "custodian_id",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.RegisterCustodian("-bad", "dom", commitment)).Message);
        Assert.Contains(
            "domain",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.RegisterCustodian("ok", "bad domain", commitment)).Message);
        Assert.Contains(
            "share_commitment",
            Assert.Throws<SurfacingException>(() =>
                Surfacing.RegisterCustodian("ok", "dom", "abcd")).Message);
    }
}
