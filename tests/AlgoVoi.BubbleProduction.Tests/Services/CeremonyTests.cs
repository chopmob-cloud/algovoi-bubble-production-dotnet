using System.Security.Cryptography;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class CeremonyTests
{
    private const long Now = 1_700_000_000;
    private const string Suite = "bubble-production-ceremony-v1";

    private sealed class CeremonyFixture
    {
        public required CeremonyPolicy Policy { get; init; }

        public required HybridKeyPair[] Keys { get; init; }

        public required string RootCommitment { get; init; }

        public required byte[][] Shards { get; init; }

        public required CanonValue Metadata { get; init; }

        public required byte[] Habitat { get; init; }
    }

    private static string Sha256Hex(byte[] data) => Bytes.BytesToHex(SHA256.HashData(data));

    private static HybridKeyPair DeterministicKeypair(string label)
    {
        var seed = SHA256.HashData(Bytes.Utf8($"ceremony-test-key-{label}"));
        return HybridKeyPair.FromPrivateSeeds(seed, seed);
    }

    private static string NonceFor(string label) => Sha256Hex(Bytes.Utf8(label));

    private static (CeremonyPolicy Policy, HybridKeyPair[] Keys) FixturePolicy()
    {
        var labels = new[] { "d1", "d2", "d3" };
        var keys = labels.Select(DeterministicKeypair).ToArray();
        var domainKeys = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal);
        for (var i = 0; i < labels.Length; i++)
        {
            domainKeys[labels[i]] = keys[i].Public;
        }

        var policy = new CeremonyPolicy(
            2,
            3,
            domainKeys,
            new[] { "derive_era_key", "seal", "open" });
        return (policy, keys);
    }

    private static CeremonyFixture MakeFixture()
    {
        var (policy, keys) = FixturePolicy();
        var f = Section("rotation");
        var oldSplit = Field(f, "old_split");
        var metadata = Field(oldSplit, "metadata");
        var shards = Field(oldSplit, "shards").ArrayValue
            .Select(item => Bytes.MustHexToBytes(item.StringValue))
            .ToArray();
        return new CeremonyFixture
        {
            Policy = policy,
            Keys = keys,
            RootCommitment = Str(metadata, "root_commitment"),
            Shards = shards,
            Metadata = metadata,
            Habitat = Bytes.MustHexToBytes(Str(f, "habitat")),
        };
    }

    private static CanonValue Topology() => Obj(
        ("k", Int(2)),
        ("n", Int(3)),
        ("domains", Arr(StrValue("d1"), StrValue("d2"), StrValue("d3"))));

    private static CanonValue MakeRequest(
        CeremonyFixture fixture,
        string action,
        string cert,
        string nonce,
        long createdAt) =>
        Ceremony.MakeCeremonyRequest(new CeremonyRequestArgs
        {
            Action = action,
            RootCommitment = fixture.RootCommitment,
            TargetEra = 4,
            Purpose = "era-use",
            SuiteId = Suite,
            CertificateId = cert,
            Topology = Topology(),
            Nonce = nonce,
            CreatedAt = createdAt,
        });

    private static CanonValue Approvals(CeremonyFixture fixture, CanonValue request, params (string Domain, int Index)[] domains) =>
        Arr(domains
            .Select(entry => Ceremony.SignCeremonyApproval(fixture.Keys[entry.Index], request, entry.Domain))
            .ToArray());

    private static CanonValue Operation(CeremonyFixture fixture) => Obj(
        ("shards", Arr(fixture.Shards.Select(shard => StrValue(Bytes.Base64Encode(shard))).ToArray())),
        ("metadata", fixture.Metadata),
        ("habitat", StrValue(Bytes.BytesToHex(fixture.Habitat))),
        ("habitat_digest", StrValue(Sha256Hex(fixture.Habitat))),
        ("mlkem_ct_digest", StrValue(Sha256Hex(Bytes.Utf8("ct")))),
        ("purpose", StrValue("era-use")));

    private static Func<string, (int ExitCode, string StdOut)> InProcessWorker() =>
        payloadText =>
        {
            var payload = Canon.Loads(payloadText);
            var output = CeremonyWorker.RunWorkerRequest(payload);
            var ok = Field(output, "ok").BoolValue;
            return (ok ? 0 : 1, CeremonyWorker.WorkerOutputJson(output) + "\n");
        };

    private static CeremonyCoordinatorOptions CoordinatorOptions(
        Func<string, (int ExitCode, string StdOut)>? transport = null,
        IReadOnlyList<string>? workerCommand = null,
        double timeout = 5.0,
        ProductionMetrics? metrics = null) =>
        new()
        {
            Clock = () => Now,
            WorkerTransport = transport,
            WorkerCommand = workerCommand,
            WorkerTimeout = timeout,
            Metrics = metrics ?? new ProductionMetrics(),
        };

    private static TErr Throws<TErr>(Action action) where TErr : Exception => Assert.Throws<TErr>(action);

    private static CeremonyException CeremonyErr(Action action, string needle)
    {
        CeremonyException? error = null;
        try
        {
            action();
        }
        catch (CeremonyException ex)
        {
            error = ex;
        }

        Assert.NotNull(error);
        Assert.True(error!.Message.Contains(needle, StringComparison.Ordinal), $"error {error.Message} missing {needle}");
        return error!;
    }

    private static string Repeat(string text, int count) =>
        string.Concat(Enumerable.Repeat(text, count));

    [Fact]
    public void SealOpenRoundtripAndReplay()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var metrics = new ProductionMetrics();
        var coordinator = new CeremonyCoordinator(
            fixture.Policy,
            statePath,
            CoordinatorOptions(InProcessWorker(), metrics: metrics));
        Assert.Equal(dir.Join("state.json.vault"), coordinator.VaultStorePath);
        Assert.Equal(Path.GetFullPath(statePath), coordinator.StatePath);

        var sealRequest = MakeRequest(fixture, "seal", "cert-seal-1", NonceFor("seal-1"), Now);
        var sealApprovals = Approvals(fixture, sealRequest, ("d1", 0), ("d2", 1));
        var hostileVault = dir.Join("caller-vault");
        var sealOp = ObjWith(
            ObjWith(
                Operation(fixture),
                "plaintext",
                StrValue(Bytes.BytesToHex(Bytes.Utf8("ceremony-secret")))),
            "vault_store",
            StrValue(hostileVault));
        var sealed0 = coordinator.Execute(sealRequest, sealApprovals, Ceremony.OperationOptions(sealOp));
        var blob = Str(sealed0, "blob");
        Assert.Equal(0, blob.Length % 2);
        Assert.True(Directory.Exists(coordinator.VaultStorePath));
        var state = Canon.Loads(File.ReadAllText(statePath));
        Assert.Equal("bubble-production-ceremony-state-v1", Str(state, "schema"));
        Assert.Single(Field(state, "certificates").ArrayValue);
        Assert.Single(Field(state, "nonces").ArrayValue);
        Assert.Contains("ceremony_latency_seconds", metrics.RenderPrometheus());

        CeremonyErr(
            () => coordinator.Execute(sealRequest, sealApprovals, Ceremony.OperationOptions(sealOp)),
            "certificate already used");
        var replay = Throws<CeremonyReplayException>(
            () => coordinator.Execute(sealRequest, sealApprovals, Ceremony.OperationOptions(sealOp)));
        Assert.IsType<CeremonyReplayException>(replay);

        var openRequest = MakeRequest(fixture, "open", "cert-open-1", NonceFor("open-1"), Now);
        var openApprovals = Approvals(fixture, openRequest, ("d2", 1), ("d3", 2));
        var openOp = ObjWith(
            ObjWith(Operation(fixture), "blob", StrValue(blob)),
            "vault_store",
            StrValue(hostileVault));
        var opened = coordinator.Execute(openRequest, openApprovals, Ceremony.OperationOptions(openOp));
        Assert.Equal(
            Bytes.BytesToHex(Bytes.Utf8("ceremony-secret")),
            Str(opened, "plaintext"));
        Assert.True(Directory.Exists(coordinator.VaultStorePath));
        Assert.False(Directory.Exists(hostileVault));
    }

    [Fact]
    public void ReplayNonceAndDeletedStateRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var coordinator = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        var request = MakeRequest(fixture, "derive_era_key", "cert-1", NonceFor("n1"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        var opOptions = Ceremony.OperationOptions(Operation(fixture));
        coordinator.Execute(request, approval, opOptions);

        var sameCert = MakeRequest(fixture, "derive_era_key", "cert-1", NonceFor("n2"), Now);
        CeremonyErr(
            () => coordinator.Execute(sameCert, Approvals(fixture, sameCert, ("d1", 0), ("d2", 1)), opOptions),
            "certificate already used");
        var sameNonce = MakeRequest(fixture, "derive_era_key", "cert-2", NonceFor("n1"), Now);
        CeremonyErr(
            () => coordinator.Execute(sameNonce, Approvals(fixture, sameNonce, ("d1", 0), ("d2", 1)), opOptions),
            "nonce already used");

        File.Delete(statePath);
        Assert.True(File.Exists(dir.Join("state.json.lock")));
        var fresh = MakeRequest(fixture, "derive_era_key", "cert-3", NonceFor("n3"), Now);
        var error = CeremonyErr(
            () => coordinator.Execute(fresh, Approvals(fixture, fresh, ("d1", 0), ("d2", 1)), opOptions),
            "ceremony state is missing after prior use");
        Assert.Equal(typeof(CeremonyException), error.GetType());
    }

    [Fact]
    public void ValidationRefusals()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var coordinator = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        var request = MakeRequest(fixture, "derive_era_key", "cert-v", NonceFor("nv"), Now);
        var opOptions = Ceremony.OperationOptions(Operation(fixture));
        var goodApprovals = Approvals(fixture, request, ("d1", 0), ("d2", 1));

        CeremonyErr(
            () => coordinator.Execute(request, Approvals(fixture, request, ("d1", 0)), opOptions),
            "insufficient ceremony approvals");
        CeremonyErr(
            () => coordinator.Execute(request, Approvals(fixture, request, ("d1", 0), ("d1", 0)), opOptions),
            "duplicate approval domain");
        var forged = Ceremony.SignCeremonyApproval(fixture.Keys[1], request, "d1");
        CeremonyErr(
            () => coordinator.Execute(
                request,
                Arr(forged, Ceremony.SignCeremonyApproval(fixture.Keys[1], request, "d2")),
                opOptions),
            "approval signature is invalid");
        var unregistered = Ceremony.SignCeremonyApproval(fixture.Keys[0], request, "d4");
        CeremonyErr(
            () => coordinator.Execute(
                request,
                Arr(unregistered, Ceremony.SignCeremonyApproval(fixture.Keys[1], request, "d2")),
                opOptions),
            "unregistered domain");
        CeremonyErr(
            () => coordinator.Execute(request, StrValue("not-a-list"), opOptions),
            "approvals must be a list");

        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "schema", StrValue("bad")), goodApprovals, opOptions),
            "ceremony request schema mismatch");
        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "action", StrValue("root")), goodApprovals, opOptions),
            "ceremony action is not allowed");
        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "root_commitment", StrValue("zz")), goodApprovals, opOptions),
            "root_commitment must be 64 lowercase hex");
        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "target_era", Int(0)), goodApprovals, opOptions),
            "target_era is out of range");
        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "created_at", Int(Now - 61)), goodApprovals, opOptions),
            "stale or not yet valid");
        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "topology", ObjWith(Topology(), "k", Int(3))), goodApprovals, opOptions),
            "topology threshold does not match policy");
        CeremonyErr(
            () => coordinator.Execute(ObjWith(request, "extra", Int(1)), goodApprovals, opOptions),
            "unexpected shape");

        var valid = Ceremony.SignCeremonyApproval(fixture.Keys[0], request, "d1");
        var badApproval = ObjWith(valid, "payload", ObjWith(Field(valid, "payload"), "extra", Int(1)));
        CeremonyErr(
            () => coordinator.Execute(request, Arr(badApproval), opOptions),
            "approval payload has an unexpected shape");
        var otherRequest = MakeRequest(fixture, "seal", "cert-other", NonceFor("no"), Now);
        var mismatch = Ceremony.SignCeremonyApproval(fixture.Keys[0], otherRequest, "d1");
        CeremonyErr(
            () => coordinator.Execute(
                request,
                Arr(mismatch, Ceremony.SignCeremonyApproval(fixture.Keys[1], request, "d2")),
                opOptions),
            "approval is not bound to this request");

        CeremonyErr(
            () => coordinator.Execute(request, goodApprovals, StrValue("not-options")),
            "operation must be a dict");
        CeremonyErr(
            () => coordinator.Execute(request, goodApprovals, Obj()),
            "operation must be a dict");
        Assert.False(File.Exists(statePath));
    }

    [Fact]
    public void PolicyValidation()
    {
        var labels = new[] { "d1", "d2", "d3" };
        var keys = labels.Select(DeterministicKeypair).ToArray();
        var domainKeys = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal);
        for (var i = 0; i < labels.Length; i++)
        {
            domainKeys[labels[i]] = keys[i].Public;
        }

        void Check(
            long k,
            long n,
            IReadOnlyDictionary<string, HybridPublicKey>? domainKeysValue,
            IReadOnlyList<string>? actions,
            long? maxClockSkew,
            long? maxEra,
            string needle)
        {
            var error = Assert.Throws<CeremonyPolicyException>(
                () => new CeremonyPolicy(k, n, domainKeysValue, actions, maxClockSkew, maxEra));
            Assert.True(error.Message.Contains(needle, StringComparison.Ordinal), $"error {error.Message} missing {needle}");
        }

        Check(1, 3, domainKeys, new[] { "seal" }, null, null, "2 <= k <= n");
        Check(4, 3, domainKeys, new[] { "seal" }, null, null, "2 <= k <= n");
        var tooFew = new Dictionary<string, HybridPublicKey>(domainKeys, StringComparer.Ordinal);
        tooFew.Remove("d3");
        Check(2, 3, tooFew, new[] { "seal" }, null, null, "at least n registered domains");
        var badName = new Dictionary<string, HybridPublicKey>(StringComparer.Ordinal)
        {
            ["bad name"] = keys[0].Public,
            ["d2"] = keys[1].Public,
            ["d3"] = keys[2].Public,
        };
        Check(2, 3, badName, new[] { "seal" }, null, null, "domain names must be bounded tokens");
        Check(2, 3, domainKeys, Array.Empty<string>(), null, null, "allowed_actions must be a non-empty tuple");
        Check(2, 3, domainKeys, new[] { "bad action" }, null, null, "actions must be bounded tokens");
        Check(2, 3, domainKeys, new[] { "root" }, null, null, "root-return actions are never allowed");
        Check(2, 3, domainKeys, new[] { "seal", "seal" }, null, null, "allowed_actions must be unique");
        Check(2, 3, domainKeys, new[] { "seal" }, 0, null, "max_clock_skew must be a positive int");
        Check(2, 3, domainKeys, new[] { "seal" }, null, 0, "max_era is out of range");
        Check(
            2,
            3,
            domainKeys,
            new[] { "seal" },
            null,
            BubbleLife.LifeMaxEpoch + 1,
            "max_era is out of range");
        var valid = new CeremonyPolicy(2, 3, domainKeys, new[] { "seal" });
        Assert.Equal(60, valid.MaxClockSkew);
        Assert.Equal(BubbleLife.LifeMaxEpoch, valid.MaxEra);
    }

    [Fact]
    public void MakeRequestAndApprovalValidation()
    {
        var fixture = MakeFixture();
        CeremonyRequestArgs Base() => new()
        {
            Action = "derive_era_key",
            RootCommitment = fixture.RootCommitment,
            TargetEra = 4,
            Purpose = "era-use",
            SuiteId = Suite,
            CertificateId = "cert-1",
            Topology = Topology(),
            Nonce = NonceFor("n"),
            CreatedAt = Now,
        };

        void Check(Action<CeremonyRequestArgs> mutate, string needle)
        {
            var args = Base();
            mutate(args);
            var error = Assert.Throws<CeremonyPolicyException>(() => Ceremony.MakeCeremonyRequest(args));
            Assert.True(error.Message.Contains(needle, StringComparison.Ordinal), $"error {error.Message} missing {needle}");
        }

        Check(a => a.Action = "bad action", "action must be a bounded token");
        Check(a => a.RootCommitment = "abc", "root_commitment must be 64 lowercase hex");
        Check(a => a.TargetEra = 0, "target_era is out of range");
        Check(a => a.Purpose = string.Empty, "purpose must be a bounded token");
        Check(a => a.SuiteId = "bad suite", "suite_id must be a bounded token");
        Check(a => a.CertificateId = string.Empty, "certificate_id must be a bounded token");
        Check(a => a.Nonce = "zz", "nonce must be 64 lowercase hex");
        Check(a => a.CreatedAt = -1, "created_at must be a non-negative int");
        Check(a => a.Topology = ObjWith(Topology(), "extra", Int(1)), "topology must contain k, n and domains");
        Check(a => a.Topology = ObjWith(Topology(), "k", Int(1)), "topology threshold is invalid");
        Check(
            a => a.Topology = ObjWith(Topology(), "domains", Arr(StrValue("d1"))),
            "topology domains must match n");
        Check(
            a => a.Topology = ObjWith(
                Topology(),
                "domains",
                Arr(StrValue("d1"), StrValue("d1"), StrValue("d3"))),
            "topology domains must be unique");
        var request = Ceremony.MakeCeremonyRequest(Base());
        Assert.Equal(10, request.ObjectValue.Count);
        CeremonyErr(
            () => Ceremony.SignCeremonyApproval(fixture.Keys[0], request, "bad domain"),
            "domain must be a bounded token");
    }

    [Fact]
    public void StateValidationAndDeletedState()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state-bad.json");
        var cases = new (string Raw, string Needle)[]
        {
            ("{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":\"bad\",\"nonces\":[]}", "ceremony state is malformed"),
            ("{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":[],\"nonces\":[],\"extra\":1}", "ceremony state is malformed"),
            ("{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":[],\"nonces\":[\"bad\"]}", "ceremony state is malformed"),
            ("{not json", "ceremony state is unreadable"),
        };
        foreach (var (raw, needle) in cases)
        {
            File.WriteAllText(statePath, raw);
            CeremonyErr(
                () => new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker())),
                needle);
        }

        File.WriteAllText(
            statePath,
            "{\"schema\":\"bubble-production-ceremony-state-v1\",\"certificates\":[\"cert-prior\"],\"nonces\":[]}");
        var coordinator = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        var request = MakeRequest(fixture, "derive_era_key", "cert-prior", NonceFor("prior"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        CeremonyErr(
            () => coordinator.Execute(request, approval, Ceremony.OperationOptions(Operation(fixture))),
            "certificate already used");
    }

    [Fact]
    public void WorkerDirectValidationAndDeriveKey()
    {
        var fixture = MakeFixture();
        var request = MakeRequest(fixture, "derive_era_key", "cert-1", NonceFor("n"), Now);
        var op = Operation(fixture);
        var payload = Obj(("request", request), ("operation", op));
        var output = CeremonyWorker.RunWorkerRequest(payload);
        Assert.True(Field(output, "ok").BoolValue);
        var eraKey = Str(Field(output, "result"), "era_key");
        Assert.Equal(64, eraKey.Length);
        var metadata = Rotation.MetadataFromValue(fixture.Metadata);
        var custody = new RootCustody(fixture.Shards, metadata);
        custody.Enter();
        byte[] direct;
        try
        {
            direct = custody.DeriveEraKey(
                Suite,
                4,
                Bytes.MustHexToBytes(Sha256Hex(fixture.Habitat)),
                Bytes.MustHexToBytes(Sha256Hex(Bytes.Utf8("ct"))),
                "era-use");
        }
        finally
        {
            custody.Exit();
        }

        Assert.Equal(Bytes.BytesToHex(direct), eraKey);

        CeremonyValueErr(payload, "unsupported ceremony action", p =>
            ObjWith(p, "request", ObjWith(request, "action", StrValue("root"))));
        var badAction = CeremonyWorker.RunWorkerRequest(
            ObjWith(payload, "request", ObjWith(request, "action", StrValue("root"))));
        Assert.False(Field(badAction, "ok").BoolValue);
        Assert.Equal("unsupported ceremony action", Str(badAction, "error"));
        Assert.Equal(Obj(), Field(badAction, "result"));

        CeremonyValueErr(StrValue("bad"), "worker payload must contain request and operation", null);
        CeremonyValueErr(Obj(("request", request)), "worker payload must contain request and operation", null);
        CeremonyValueErr(
            Obj(("request", StrValue("bad")), ("operation", op)),
            "worker request and operation must be objects",
            null);
        CeremonyValueErr(payload, "operation metadata must be an object", p => ObjWith(p, "operation", ObjWithout(op, "metadata")));
        CeremonyValueErr(
            payload,
            "root commitment mismatch",
            p => ObjWith(
                p,
                "operation",
                ObjWith(
                    op,
                    "metadata",
                    ObjWith(fixture.Metadata, "root_commitment", StrValue(Repeat("00", 32))))));
        CeremonyValueErr(payload, "operation shards are required", p => ObjWith(p, "operation", ObjWith(op, "shards", Arr())));
        CeremonyValueErr(
            payload,
            "shard encoding must be a string",
            p => ObjWith(p, "operation", ObjWith(op, "shards", Arr(Int(1)))));
        CeremonyValueErr(
            payload,
            "shard encoding is invalid",
            p => ObjWith(p, "operation", ObjWith(op, "shards", Arr(StrValue("!!!!")))));
        CeremonyValueErr(
            payload,
            "ERA KDF digests must be 32 bytes",
            p => ObjWith(p, "operation", ObjWith(op, "habitat_digest", StrValue("00"))));
        CeremonyValueErr(
            payload,
            "habitat must be lowercase hex",
            p => ObjWith(p, "operation", ObjWith(op, "habitat", StrValue("ZZ"))));
        CeremonyValueErr(
            payload,
            "ceremony request schema mismatch",
            p => ObjWith(p, "request", ObjWith(request, "schema", StrValue("bad"))));
    }

    private static void CeremonyValueErr(
        CanonValue basePayload,
        string expectedError,
        Func<CanonValue, CanonValue>? mutate)
    {
        var payload = mutate is null ? basePayload : mutate(basePayload);
        var output = CeremonyWorker.RunWorkerRequest(payload);
        Assert.False(Field(output, "ok").BoolValue);
        Assert.Equal(expectedError, Str(output, "error"));
        Assert.Equal(Obj(), Field(output, "result"));
    }

    [Fact]
    public void WorkerCliProtocolAndErrors()
    {
        Assert.False(CeremonyWorker.RunCeremonyWorkerCli([]).Handled);
        var other = CeremonyWorker.RunCeremonyWorkerCli(["other"]);
        Assert.False(other.Handled);
        Assert.Equal(0, other.ExitCode);

        var (code1, stdout1) = RunWorkerCli("not json");
        Assert.Equal(1, code1);
        var parsed1 = Canon.Loads(stdout1.Trim());
        Assert.False(Field(parsed1, "ok").BoolValue);
        Assert.Contains("invalid worker input", Str(parsed1, "error"));

        var (code2, stdout2) = RunWorkerCli("{\"request\":{\"action\":\"root\"},\"operation\":{}}");
        Assert.Equal(1, code2);
        var parsed2 = Canon.Loads(stdout2.Trim());
        Assert.False(Field(parsed2, "ok").BoolValue);
        Assert.Equal("unsupported ceremony action", Str(parsed2, "error"));

        Assert.Equal("{}", CeremonyWorker.WorkerOutputJson(Obj()));
        var outValue = Obj(
            ("ok", BoolValue(true)),
            ("result", Obj()),
            ("error", StrValue(string.Empty)));
        Assert.Equal(
            "{\"error\": \"\", \"ok\": true, \"result\": {}}",
            CeremonyWorker.WorkerOutputJson(outValue));

        // Invalid UTF-8 input is refused on the byte-stream entrypoint.
        using var input = new MemoryStream([0xFF, 0xFE]);
        using var output = new MemoryStream();
        var code3 = CeremonyWorker.CeremonyWorkerMain(input, output);
        Assert.Equal(1, code3);
        var text = Encoding.UTF8.GetString(output.ToArray());
        var parsed3 = Canon.Loads(text.Trim());
        Assert.Contains("invalid worker input: invalid utf8", Str(parsed3, "error"));
    }

    private static (int Code, string StdOut) RunWorkerCli(string input)
    {
        using var reader = new StringReader(input);
        using var writer = new StringWriter();
        var code = CeremonyWorker.CeremonyWorkerMain(reader, writer);
        return (code, writer.ToString());
    }

    [Fact]
    public void WorkerErrorsAndTimeout()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var request = MakeRequest(fixture, "derive_era_key", "cert-w", NonceFor("w"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        var op = ObjWith(Operation(fixture), "shards", Arr());
        var opOptions = Ceremony.OperationOptions(op);

        var coordinator = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        var error = CeremonyErr(
            () => coordinator.Execute(request, approval, opOptions),
            "ceremony worker refused");
        Assert.IsType<CeremonyWorkerException>(error);
        Assert.True(File.Exists(statePath), "state consumed before worker invocation");

        var stateMissing = dir.Join("state-missing.json");
        var missing = new CeremonyCoordinator(
            fixture.Policy,
            stateMissing,
            CoordinatorOptions(workerCommand: ["definitely-not-a-real-worker-binary-xyz"]));
        var request2 = MakeRequest(fixture, "derive_era_key", "cert-w2", NonceFor("w2"), Now);
        var approval2 = Approvals(fixture, request2, ("d1", 0), ("d2", 1));
        var op2 = Ceremony.OperationOptions(Operation(fixture));
        CeremonyErr(() => missing.Execute(request2, approval2, op2), "failed to start or timed out");

        var slowCommand = OperatingSystem.IsWindows()
            ? new[] { "cmd", "/c", "ping -n 3 127.0.0.1 >nul" }
            : new[] { "sh", "-c", "sleep 2" };
        var stateSlow = dir.Join("state-slow.json");
        var slow = new CeremonyCoordinator(
            fixture.Policy,
            stateSlow,
            new CeremonyCoordinatorOptions
            {
                Clock = () => Now,
                WorkerCommand = slowCommand,
                WorkerTimeout = 0.1,
            });
        var request3 = MakeRequest(fixture, "derive_era_key", "cert-w3", NonceFor("w3"), Now);
        var approval3 = Approvals(fixture, request3, ("d1", 0), ("d2", 1));
        CeremonyErr(() => slow.Execute(request3, approval3, op2), "failed to start or timed out");
    }

    [Fact]
    public void WorkerTimeoutCoversBlockedStdinWrite()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state-stdin.json");
        var slowCommand = OperatingSystem.IsWindows()
            ? new[] { "ping", "-n", "3", "127.0.0.1" }
            : new[] { "sleep", "2" };
        var coordinator = new CeremonyCoordinator(
            fixture.Policy,
            statePath,
            new CeremonyCoordinatorOptions
            {
                Clock = () => Now,
                WorkerCommand = slowCommand,
                WorkerTimeout = 0.3,
            });
        var request = MakeRequest(fixture, "seal", "cert-stdin", NonceFor("stdin"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        var op = ObjWith(
            Operation(fixture),
            "plaintext",
            StrValue(Bytes.BytesToHex(Enumerable.Repeat((byte)7, 200_000).ToArray())));
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var error = CeremonyErr(
            () => coordinator.Execute(request, approval, Ceremony.OperationOptions(op)),
            "failed to start or timed out");
        var elapsed = System.Diagnostics.Stopwatch.GetElapsedTime(started);
        Assert.IsType<CeremonyWorkerException>(error);
        Assert.True(elapsed < TimeSpan.FromMilliseconds(1500), $"stdin write outlived worker timeout: {elapsed}");
    }

    [Fact]
    public async Task ConcurrencySingleUse()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var request = MakeRequest(fixture, "seal", "cert-c", NonceFor("c"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        var op = ObjWith(
            Operation(fixture),
            "plaintext",
            StrValue(Bytes.BytesToHex(Bytes.Utf8("concurrent-secret"))));
        var opOptions = Ceremony.OperationOptions(op);
        using var gate = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            var coordinator = new CeremonyCoordinator(
                fixture.Policy,
                statePath,
                CoordinatorOptions(InProcessWorker()));
            gate.Wait();
            return coordinator.Execute(request, approval, opOptions);
        })).ToArray();
        gate.Set();
        await Task.WhenAll(tasks.Select(async task =>
        {
            try
            {
                await task;
            }
            catch (CeremonyReplayException)
            {
                // expected for three of four callers
            }
        }));
        var successes = tasks.Count(task => task.IsCompletedSuccessfully);
        var replays = tasks.Count(task => task.IsFaulted && task.Exception!.InnerException is CeremonyReplayException);
        Assert.Equal(1, successes);
        Assert.Equal(3, replays);
        var state = Canon.Loads(File.ReadAllText(statePath));
        Assert.Single(Field(state, "certificates").ArrayValue);
        Assert.Single(Field(state, "nonces").ArrayValue);
    }

    [Fact]
    public void LockMarkerAndCallbackErrorRelease()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var lockPath = dir.Join("state.json.lock");
        var first = Ceremony.WithCeremonyFileLock(statePath, existed =>
        {
            Assert.False(existed);
            return 1;
        });
        Assert.Equal(1, first);
        Assert.True(File.Exists(lockPath));
        var second = Ceremony.WithCeremonyFileLock(statePath, existed =>
        {
            Assert.True(existed);
            return 2;
        });
        Assert.Equal(2, second);
        Assert.Throws<CeremonyException>(() => Ceremony.WithCeremonyFileLock<int>(statePath, existed =>
        {
            Assert.True(existed);
            throw new CeremonyException("callback failure");
        }));
        var third = Ceremony.WithCeremonyFileLock(statePath, existed =>
        {
            Assert.True(existed);
            return 3;
        });
        Assert.Equal(3, third);
        Assert.True(File.Exists(lockPath));
    }

    [Fact]
    public void WorkerEnvironmentAllowlist()
    {
        Environment.SetEnvironmentVariable("BUBBLE_TEST_SECRET", "must-not-leak");
        try
        {
            var env = Ceremony.WorkerEnvironment();
            Assert.Equal(env, CeremonyPolicy.WorkerEnvironment());
            var allow = new[]
            {
                "PATH", "SYSTEMROOT", "WINDIR", "PATHEXT", "TEMP", "TMP", "HOME", "LANG", "LC_ALL",
            };
            foreach (var key in env.Keys)
            {
                Assert.Contains(key, allow);
            }

            Assert.False(env.ContainsKey("BUBBLE_TEST_SECRET"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("BUBBLE_TEST_SECRET", null);
        }
    }

    [Fact]
    public void WorkerSubprocessDoesNotInheritParentEnvironment()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state-env.json");
        string[] command;
        string script;
        if (OperatingSystem.IsWindows())
        {
            var path = dir.Join("envcheck.cmd");
            script = "@echo off\r\n"
                + "more >nul\r\n"
                + "if defined BUBBLE_TEST_SECRET (\r\n"
                + "  echo {\"ok\":true,\"result\":{\"leaked\":true},\"error\":\"\"}\r\n"
                + ") else (\r\n"
                + "  echo {\"ok\":true,\"result\":{\"leaked\":false},\"error\":\"\"}\r\n"
                + ")\r\n";
            File.WriteAllText(path, script, new UTF8Encoding(false));
            command = ["cmd.exe", "/d", "/c", path];
        }
        else
        {
            var path = dir.Join("envcheck.sh");
            script = "cat >/dev/null\n"
                + "if [ -n \"${BUBBLE_TEST_SECRET+x}\" ]; then\n"
                + "  printf '%s\\n' '{\"ok\":true,\"result\":{\"leaked\":true},\"error\":\"\"}'\n"
                + "else\n"
                + "  printf '%s\\n' '{\"ok\":true,\"result\":{\"leaked\":false},\"error\":\"\"}'\n"
                + "fi\n";
            File.WriteAllText(path, script, new UTF8Encoding(false));
            command = ["/bin/sh", path];
        }

        Environment.SetEnvironmentVariable("BUBBLE_TEST_SECRET", "must-not-leak");
        try
        {
            var coordinator = new CeremonyCoordinator(
                fixture.Policy,
                statePath,
                CoordinatorOptions(workerCommand: command));
            var request = MakeRequest(fixture, "derive_era_key", "cert-env", NonceFor("env"), Now);
            var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
            var result = coordinator.Execute(
                request,
                approval,
                Ceremony.OperationOptions(Operation(fixture)));
            Assert.False(result.ObjectValue["leaked"].BoolValue, "ceremony worker inherited BUBBLE_TEST_SECRET");
        }
        finally
        {
            Environment.SetEnvironmentVariable("BUBBLE_TEST_SECRET", null);
        }
    }

    [Fact]
    public void StatePathRelativeIsAbsolute()
    {
        var fixture = MakeFixture();
        var relative = $"rel-state-{Environment.ProcessId}.json";
        var coordinator = new CeremonyCoordinator(fixture.Policy, relative, CoordinatorOptions(InProcessWorker()));
        Assert.True(Path.IsPathFullyQualified(coordinator.StatePath));
        Assert.Equal(Path.Combine(Directory.GetCurrentDirectory(), relative), coordinator.StatePath);
        Assert.Equal($"{relative}.vault", Path.GetFileName(coordinator.VaultStorePath));
    }

    [Fact]
    public void OpenReadsLegacyRootDerivedBlob()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var coordinator = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        var f = Section("rotation");
        var oldRoot = Bytes.MustHexToBytes(Str(f, "old_root"));
        var key = BubbleLife.KeyAt(oldRoot, 4);
        var blob = BubbleLife.Seal(key, Bytes.Utf8("legacy-secret"), 4, fixture.Habitat);
        var request = MakeRequest(fixture, "open", "cert-legacy", NonceFor("legacy"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        var op = ObjWith(Operation(fixture), "blob", StrValue(Bytes.BytesToHex(blob)));
        var opened = coordinator.Execute(request, approval, Ceremony.OperationOptions(op));
        Assert.Equal(Bytes.BytesToHex(Bytes.Utf8("legacy-secret")), Str(opened, "plaintext"));
    }

    [Fact]
    public void CoordinatorConstructionRefusals()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        foreach (var timeout in new[] { 0.0, -1.0, double.NaN, double.PositiveInfinity })
        {
            CeremonyErr(
                () => new CeremonyCoordinator(
                    fixture.Policy,
                    statePath,
                    new CeremonyCoordinatorOptions
                    {
                        Clock = () => Now,
                        WorkerCommand = ["x"],
                        WorkerTimeout = timeout,
                    }),
                "worker_timeout must be positive");
        }

        File.WriteAllText(statePath, "[]");
        CeremonyErr(
            () => new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker())),
            "ceremony state is malformed");
    }

    [Fact]
    public void CrossCoordinatorReplayRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var fixture = MakeFixture();
        var statePath = dir.Join("state.json");
        var request = MakeRequest(fixture, "derive_era_key", "cert-cross", NonceFor("cross"), Now);
        var approval = Approvals(fixture, request, ("d1", 0), ("d2", 1));
        var opOptions = Ceremony.OperationOptions(Operation(fixture));
        var first = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        first.Execute(request, approval, opOptions);
        var second = new CeremonyCoordinator(fixture.Policy, statePath, CoordinatorOptions(InProcessWorker()));
        var error = Throws<CeremonyReplayException>(() => second.Execute(request, approval, opOptions));
        Assert.Contains("certificate already used", error.Message);
    }

    [Fact]
    public async Task FileLockExcludesConcurrentThreads()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var active = 0;
        var maxActive = 0;
        var tasks = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            for (var i = 0; i < 3; i++)
            {
                Ceremony.WithCeremonyFileLock(statePath, _ =>
                {
                    var current = Interlocked.Increment(ref active);
                    while (true)
                    {
                        var observed = Volatile.Read(ref maxActive);
                        if (observed >= current || Interlocked.CompareExchange(ref maxActive, current, observed) == observed)
                        {
                            break;
                        }
                    }

                    Thread.Sleep(2);
                    Interlocked.Decrement(ref active);
                    return true;
                });
            }
        })).ToArray();
        await Task.WhenAll(tasks);
        Assert.Equal(1, maxActive);
    }

    [Fact]
    public void LockFilePermissions()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        Ceremony.WithCeremonyFileLock(statePath, _ => true);
        var lockPath = dir.Join("state.json.lock");
        Assert.True(File.Exists(lockPath));
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(lockPath);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
        }
    }
}
