using System.Security.Cryptography;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class CeremonyLauncherTests : IDisposable
{
    private const string Suite = "bubble-production-ceremony-v1";

    public CeremonyLauncherTests()
    {
        CeremonyLauncher.DefaultWorkerTransport = InProcessWorker();
    }

    public void Dispose()
    {
        CeremonyLauncher.DefaultWorkerTransport = null;
    }

    private static Func<string, (int ExitCode, string StdOut)> InProcessWorker() =>
        payloadText =>
        {
            var payload = Canon.Loads(payloadText);
            var output = CeremonyWorker.RunWorkerRequest(payload);
            var ok = Field(output, "ok").BoolValue;
            return (ok ? 0 : 1, CeremonyWorker.WorkerOutputJson(output) + "\n");
        };

    private static string Sha256Hex(byte[] data) => Bytes.BytesToHex(SHA256.HashData(data));

    private static HybridKeyPair DeterministicKeypair(string label)
    {
        var seed = SHA256.HashData(Bytes.Utf8($"ceremony-launcher-test-{label}"));
        return HybridKeyPair.FromPrivateSeeds(seed, seed);
    }

    private static HybridKeyPair[] PolicyKeys() =>
        new[] { "d1", "d2", "d3" }.Select(DeterministicKeypair).ToArray();

    private static CanonValue PolicyObject(HybridKeyPair[] keys)
    {
        var pairs = new List<KeyValuePair<string, CanonValue>>();
        for (var i = 0; i < keys.Length; i++)
        {
            pairs.Add(new KeyValuePair<string, CanonValue>($"d{i + 1}", keys[i].Public.ToCanon()));
        }

        return Obj(
            ("k", Int(2)),
            ("n", Int(3)),
            ("domain_keys", CanonValue.Object(pairs)),
            ("allowed_actions", Arr(StrValue("derive_era_key"), StrValue("seal"))));
    }

    private static void WriteCanon(string path, CanonValue value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? ".");
        File.WriteAllText(path, Canon.Dumps(value));
    }

    private sealed class LauncherInputs
    {
        public required string PolicyFile { get; init; }

        public required string RequestFile { get; init; }

        public required string ApprovalsFile { get; init; }

        public required string OperationFile { get; init; }

        public required string StatePath { get; init; }

        public string[] Args() =>
        [
            "--policy", PolicyFile,
            "--state", StatePath,
            "--request", RequestFile,
            "--approvals", ApprovalsFile,
            "--operation", OperationFile,
        ];
    }

    private static LauncherInputs MakeInputs(string dir, Func<CanonValue, CanonValue>? mutateOperation = null)
    {
        Directory.CreateDirectory(dir);
        var keys = PolicyKeys();
        var policy = PolicyObject(keys);
        var f = Section("rotation");
        var oldSplit = Field(f, "old_split");
        var metadata = Field(oldSplit, "metadata");
        var shards = Field(oldSplit, "shards").ArrayValue
            .Select(item => Bytes.MustHexToBytes(item.StringValue))
            .ToArray();
        var request = Ceremony.MakeCeremonyRequest(new CeremonyRequestArgs
        {
            Action = "derive_era_key",
            RootCommitment = Str(metadata, "root_commitment"),
            TargetEra = 4,
            Purpose = "era-use",
            SuiteId = Suite,
            CertificateId = "cert-launch-1",
            Topology = Obj(
                ("k", Int(2)),
                ("n", Int(3)),
                ("domains", Arr(StrValue("d1"), StrValue("d2"), StrValue("d3")))),
            Nonce = Sha256Hex(Bytes.Utf8("launch-nonce-1")),
            CreatedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        });
        var approval1 = Ceremony.SignCeremonyApproval(keys[0], request, "d1");
        var approval2 = Ceremony.SignCeremonyApproval(keys[1], request, "d2");
        var habitat = Bytes.Utf8("ceremony-habitat");
        var operation = Obj(
            ("shards", Arr(shards.Select(shard => StrValue(Bytes.Base64Encode(shard))).ToArray())),
            ("metadata", metadata),
            ("habitat", StrValue(Bytes.BytesToHex(habitat))),
            ("habitat_digest", StrValue(Sha256Hex(habitat))),
            ("mlkem_ct_digest", StrValue(Sha256Hex(Bytes.Utf8("ct")))),
            ("purpose", StrValue("era-use")),
            ("plaintext", StrValue(Bytes.BytesToHex(Bytes.Utf8("ceremony-secret")))),
            ("blob", StrValue(string.Empty)));
        if (mutateOperation is not null)
        {
            operation = mutateOperation(operation);
        }

        var policyFile = Path.Combine(dir, "policy.json");
        var requestFile = Path.Combine(dir, "request.json");
        var approvalsFile = Path.Combine(dir, "approvals.json");
        var operationFile = Path.Combine(dir, "operation.json");
        WriteCanon(policyFile, policy);
        WriteCanon(requestFile, request);
        WriteCanon(approvalsFile, Obj(("approvals", Arr(approval1, approval2))));
        WriteCanon(operationFile, operation);
        return new LauncherInputs
        {
            PolicyFile = policyFile,
            RequestFile = requestFile,
            ApprovalsFile = approvalsFile,
            OperationFile = operationFile,
            StatePath = Path.Combine(dir, "state.json"),
        };
    }

    private static CeremonyLauncherException LauncherErr(Action action, string needle)
    {
        var error = Assert.Throws<CeremonyLauncherException>(action);
        Assert.True(error.Message.Contains(needle, StringComparison.Ordinal), $"error {error.Message} missing {needle}");
        return error;
    }

    private static Exception RunErr(Action action, string needle)
    {
        Exception? error = null;
        try
        {
            action();
        }
        catch (CeremonyLauncherException ex)
        {
            error = ex;
        }
        catch (CeremonyException ex)
        {
            error = ex;
        }

        Assert.NotNull(error);
        Assert.True(error!.Message.Contains(needle, StringComparison.Ordinal), $"error {error.Message} missing {needle}");
        return error!;
    }

    private static bool HasHex64(string text)
    {
        if (text.Length < 64)
        {
            return false;
        }

        for (var i = 0; i <= text.Length - 64; i++)
        {
            var all = true;
            for (var j = 0; j < 64; j++)
            {
                var c = text[i + j];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                {
                    all = false;
                    break;
                }
            }

            if (all)
            {
                return true;
            }
        }

        return false;
    }

    [Fact]
    public void LoadPolicyValidAndDefaults()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var policy = CeremonyLauncher.LoadPolicy(policyFile);
        Assert.Equal(2, policy.K);
        Assert.Equal(3, policy.N);
        Assert.Equal(60, policy.MaxClockSkew);
        Assert.Equal(BubbleLife.LifeMaxEpoch, policy.MaxEra);
        Assert.Equal(new[] { "derive_era_key", "seal" }, policy.AllowedActions);

        var explicitPolicy = ObjWith(
            ObjWith(PolicyObject(keys), "max_clock_skew", Int(120)),
            "max_era",
            Int(9));
        WriteCanon(policyFile, explicitPolicy);
        var explicitLoaded = CeremonyLauncher.LoadPolicy(policyFile);
        Assert.Equal(120, explicitLoaded.MaxClockSkew);
        Assert.Equal(9, explicitLoaded.MaxEra);
    }

    [Fact]
    public void LoadPolicyRefusals()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var basePolicy = PolicyObject(keys);
        var file = dir.Join("policy.json");
        void Expect(CanonValue value, string needle)
        {
            WriteCanon(file, value);
            LauncherErr(() => CeremonyLauncher.LoadPolicy(file), needle);
        }

        Expect(ObjWith(basePolicy, "unexpected", Int(1)), "policy contains unknown fields");
        Expect(ObjWithout(basePolicy, "allowed_actions"), "policy is missing required fields");
        Expect(
            ObjWith(basePolicy, "allowed_actions", Arr(StrValue("root"))),
            "root-return actions are never allowed");
        Expect(ObjWith(basePolicy, "domain_keys", Arr()), "policy domain_keys must be an object");
        var emptyKeys = Obj(
            ("d1", Obj()),
            ("d2", Obj()),
            ("d3", Obj()));
        Expect(ObjWith(basePolicy, "domain_keys", emptyKeys), "policy domain key is invalid");
        Expect(
            ObjWith(basePolicy, "allowed_actions", StrValue("derive_era_key")),
            "policy allowed_actions must be a list of strings");
        LauncherErr(
            () => CeremonyLauncher.LoadPolicy(dir.Join("missing-policy.json")),
            "policy is unreadable");
        File.WriteAllText(file, "[]");
        LauncherErr(() => CeremonyLauncher.LoadPolicy(file), "policy must be a JSON object");
        File.WriteAllText(file, "not json");
        LauncherErr(() => CeremonyLauncher.LoadPolicy(file), "policy is not JSON");
        File.WriteAllText(file, new string('x', CeremonyLauncher.MaxInputBytes + 1));
        LauncherErr(() => CeremonyLauncher.LoadPolicy(file), "policy is too large");
    }

    [Fact]
    public void LoadPolicySymlinkRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var file = dir.Join("policy.json");
        WriteCanon(file, PolicyObject(keys));
        var link = dir.Join("policy-link.json");
        try
        {
            File.CreateSymbolicLink(link, file);
        }
        catch (Exception)
        {
            // Platform refuses symlink creation (for example unprivileged Windows).
            return;
        }

        LauncherErr(() => CeremonyLauncher.LoadPolicy(link), "policy is unreadable");
    }

    [Fact]
    public void BuildValidatesAndReturnsCoordinator()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var statePath = dir.Join("state.json");
        var metrics = new ProductionMetrics();
        var built = CeremonyLauncher.Build(
            policyFile,
            statePath,
            new CeremonyBuildOptions { Metrics = metrics });
        Assert.Same(metrics, built.Metrics);
        Assert.Equal(dir.Join("state.json.vault"), built.Coordinator.VaultStorePath);
        Assert.Equal(Path.GetFullPath(statePath), built.Coordinator.StatePath);
        var defaultBuilt = CeremonyLauncher.Build(policyFile, statePath);
        Assert.Equal(dir.Join("state.json.vault"), defaultBuilt.Coordinator.VaultStorePath);
        Assert.NotNull(defaultBuilt.Metrics);
        var badPolicy = dir.Join("bad-policy.json");
        WriteCanon(badPolicy, Obj());
        LauncherErr(() => CeremonyLauncher.Build(badPolicy, statePath), "policy is missing required fields");
    }

    [Fact]
    public void DestinationFailuresRefusedBeforeExecution()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var requestFile = dir.Join("request.json");
        var approvalsFile = dir.Join("approvals.json");
        var operationFile = dir.Join("operation.json");
        WriteCanon(requestFile, Obj());
        WriteCanon(approvalsFile, Obj(("approvals", Arr())));
        WriteCanon(operationFile, Obj());
        var statePath = dir.Join("state.json");
        CeremonyRunParams Base() => new()
        {
            PolicyPath = policyFile,
            StatePath = statePath,
            RequestPath = requestFile,
            ApprovalsPath = approvalsFile,
            OperationPath = operationFile,
        };

        var existing = dir.Join("existing.json");
        File.WriteAllText(existing, "x");
        RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = Base().PolicyPath,
                StatePath = Base().StatePath,
                RequestPath = Base().RequestPath,
                ApprovalsPath = Base().ApprovalsPath,
                OperationPath = Base().OperationPath,
                ResultFile = existing,
            }),
            "result file is not writable");
        RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = policyFile,
                StatePath = statePath,
                RequestPath = requestFile,
                ApprovalsPath = approvalsFile,
                OperationPath = operationFile,
                MetricsSnapshot = Path.Combine(dir.Path, "missing", "metrics.prom"),
            }),
            "metrics snapshot is not writable");
        RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = policyFile,
                StatePath = statePath,
                RequestPath = requestFile,
                ApprovalsPath = approvalsFile,
                OperationPath = operationFile,
                MetricsSnapshot = dir.Path,
            }),
            "metrics snapshot is not writable");
        var same = dir.Join("same.out");
        RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = policyFile,
                StatePath = statePath,
                RequestPath = requestFile,
                ApprovalsPath = approvalsFile,
                OperationPath = operationFile,
                MetricsSnapshot = same,
                ResultFile = same,
            }),
            "result and snapshot destinations must differ");
        Assert.False(File.Exists(statePath));
    }

    [Fact]
    public void DestinationSymlinkParentRefusal()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var requestFile = dir.Join("request.json");
        var approvalsFile = dir.Join("approvals.json");
        var operationFile = dir.Join("operation.json");
        WriteCanon(requestFile, Obj());
        WriteCanon(approvalsFile, Obj(("approvals", Arr())));
        WriteCanon(operationFile, Obj());
        var realParent = dir.Join("real-parent");
        var linkParent = dir.Join("link-parent");
        Directory.CreateDirectory(realParent);
        try
        {
            Directory.CreateSymbolicLink(linkParent, realParent);
        }
        catch (Exception)
        {
            // Platform refuses symlink creation.
            return;
        }

        RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = policyFile,
                StatePath = dir.Join("state.json"),
                RequestPath = requestFile,
                ApprovalsPath = approvalsFile,
                OperationPath = operationFile,
                MetricsSnapshot = Path.Combine(linkParent, "out"),
                ResultFile = Path.Combine(realParent, "out"),
            }),
            "result and snapshot destinations must differ");
    }

    [Fact]
    public void BadApprovalsShape()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var requestFile = dir.Join("request.json");
        var approvalsFile = dir.Join("approvals.json");
        var operationFile = dir.Join("operation.json");
        WriteCanon(requestFile, Obj());
        WriteCanon(approvalsFile, Obj(("approvals", StrValue("bad"))));
        WriteCanon(operationFile, Obj());
        var statePath = dir.Join("state.json");
        var error = LauncherErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = policyFile,
                StatePath = statePath,
                RequestPath = requestFile,
                ApprovalsPath = approvalsFile,
                OperationPath = operationFile,
            }),
            "approvals file must contain an approvals list");
        Assert.IsType<CeremonyLauncherException>(error);
        Assert.False(File.Exists(statePath));
    }

    [Fact]
    public void MainWritesSnapshotAndResultAndNeverPrintsSecret()
    {
        using var dir = new Fixtures.TempDirectory();
        var inputs = MakeInputs(dir.Path);
        var snapshot = dir.Join("metrics.prom");
        var resultFile = dir.Join("result.json");
        var args = inputs.Args().Concat(new[] { "--metrics-snapshot", snapshot, "--result-file", resultFile }).ToArray();
        var report = CeremonyLauncher.MainReport(args);
        Assert.Equal(0, report.ExitCode);
        Assert.True(report.StdErr.Length == 0);
        var parsed = Canon.Loads(report.StdOut.Trim());
        Assert.True(Field(parsed, "ok").BoolValue);
        Assert.True(Field(parsed, "result_written").BoolValue);
        Assert.False(HasHex64(report.StdOut), $"main printed secret hex: {report.StdOut}");

        var snapshotData = File.ReadAllText(snapshot);
        Assert.Contains("ceremony_latency_seconds", snapshotData);
        var written = Canon.Loads(File.ReadAllText(resultFile));
        Assert.True(Field(written, "ok").BoolValue);
        var result = Field(written, "result");
        var eraKey = Str(result, "era_key");
        Assert.Equal(64, eraKey.Length);

        var replay = CeremonyLauncher.MainReport(inputs.Args());
        Assert.Equal(1, replay.ExitCode);
        Assert.True(replay.StdErr.Length == 0);
        var replayJson = Canon.Loads(replay.StdOut.Trim());
        Assert.False(Field(replayJson, "ok").BoolValue);
        Assert.False(string.IsNullOrEmpty(Str(replayJson, "error")));
        Assert.False(HasHex64(replay.StdOut), $"replay printed secret hex: {replay.StdOut}");
    }

    [Fact]
    public void MainResultKeysWithoutResultFile()
    {
        using var dir = new Fixtures.TempDirectory();
        var inputs = MakeInputs(dir.Path);
        var report = CeremonyLauncher.MainReport(inputs.Args());
        Assert.Equal(0, report.ExitCode);
        Assert.True(report.StdErr.Length == 0);
        var parsed = Canon.Loads(report.StdOut.Trim());
        Assert.True(Field(parsed, "ok").BoolValue);
        Assert.Equal(Arr(StrValue("era_key")), Field(parsed, "result_keys"));
        Assert.False(HasHex64(report.StdOut), $"main printed secret hex: {report.StdOut}");
        Assert.True(File.Exists(inputs.StatePath));
        Assert.False(File.Exists(dir.Join("result.json")));
    }

    [Fact]
    public void MainUsageAndExitCodes()
    {
        var report = CeremonyLauncher.MainReport([]);
        Assert.Equal(2, report.ExitCode);
        Assert.True(report.StdOut.Length == 0);
        Assert.Contains("the following arguments are required", report.StdErr);
        foreach (var flag in new[] { "--policy", "--state", "--request", "--approvals", "--operation" })
        {
            Assert.Contains(flag, report.StdErr);
        }

        var bogus = CeremonyLauncher.MainReport(["--bogus", "1"]);
        Assert.Equal(2, bogus.ExitCode);
        Assert.True(bogus.StdOut.Length == 0);
        Assert.Contains("unrecognized arguments: --bogus", bogus.StdErr);
        var missingArg = CeremonyLauncher.MainReport(["--policy"]);
        Assert.Equal(2, missingArg.ExitCode);
        Assert.True(missingArg.StdOut.Length == 0);
        Assert.Contains("argument --policy: expected one argument", missingArg.StdErr);

        using var dir = new Fixtures.TempDirectory();
        var missing = dir.Join("missing");
        var args = new[]
        {
            $"--policy={missing}",
            $"--state={missing}",
            $"--request={missing}",
            $"--approvals={missing}",
            $"--operation={missing}",
        };
        var missingReport = CeremonyLauncher.MainReport(args);
        Assert.Equal(2, missingReport.ExitCode);
        Assert.True(missingReport.StdErr.Length == 0);
        var parsed = Canon.Loads(missingReport.StdOut.Trim());
        Assert.False(Field(parsed, "ok").BoolValue);
        Assert.Equal("policy is unreadable", Str(parsed, "error"));

        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var requestFile = dir.Join("request.json");
        var approvalsFile = dir.Join("approvals.json");
        var operationFile = dir.Join("operation.json");
        WriteCanon(requestFile, Obj());
        WriteCanon(operationFile, Obj());
        WriteCanon(approvalsFile, Obj(("approvals", StrValue("bad"))));
        var badReport = CeremonyLauncher.MainReport(new[]
        {
            "--policy", policyFile,
            "--state", dir.Join("state.json"),
            "--request", requestFile,
            "--approvals", approvalsFile,
            "--operation", operationFile,
        });
        Assert.Equal(2, badReport.ExitCode);
        Assert.True(badReport.StdErr.Length == 0);
        var badParsed = Canon.Loads(badReport.StdOut.Trim());
        Assert.False(Field(badParsed, "ok").BoolValue);
        Assert.Contains("approvals file must contain an approvals list", Str(badParsed, "error"));
    }

    [Fact]
    public void WorkerRefusalExitOneAndCleanup()
    {
        using var dir = new Fixtures.TempDirectory();
        var inputs = MakeInputs(
            dir.Path,
            operation => ObjWith(
                operation,
                "metadata",
                ObjWith(Field(operation, "metadata"), "root_commitment", StrValue(new string('0', 64)))));
        var snapshot = dir.Join("metrics.prom");
        var resultFile = dir.Join("result.json");
        var error = RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = inputs.PolicyFile,
                StatePath = inputs.StatePath,
                RequestPath = inputs.RequestFile,
                ApprovalsPath = inputs.ApprovalsFile,
                OperationPath = inputs.OperationFile,
                MetricsSnapshot = snapshot,
                ResultFile = resultFile,
            }),
            "ceremony worker");
        Assert.IsAssignableFrom<CeremonyException>(error);
        Assert.False(File.Exists(resultFile), "result file was not cleaned up");
        Assert.False(File.Exists(snapshot), "snapshot must not exist on failure");
        var leftovers = Directory.EnumerateFileSystemEntries(dir.Path)
            .Select(Path.GetFileName)
            .Where(name => name is not null && name.Contains(".metrics.prom.", StringComparison.Ordinal))
            .ToArray();
        Assert.Empty(leftovers);
        Assert.True(File.Exists(inputs.StatePath), "state consumed before worker");

        var report = CeremonyLauncher.MainReport(inputs.Args());
        Assert.Equal(1, report.ExitCode);
        var parsed = Canon.Loads(report.StdOut.Trim());
        Assert.False(Field(parsed, "ok").BoolValue);
        Assert.False(string.IsNullOrEmpty(Str(parsed, "error")));
    }

    [Fact]
    public void MetricsSnapshotExistingSymlinkRefused()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var requestFile = dir.Join("request.json");
        var approvalsFile = dir.Join("approvals.json");
        var operationFile = dir.Join("operation.json");
        WriteCanon(requestFile, Obj());
        WriteCanon(approvalsFile, Obj(("approvals", Arr())));
        WriteCanon(operationFile, Obj());
        var target = dir.Join("target.prom");
        File.WriteAllText(target, "x");
        var link = dir.Join("metrics-link.prom");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception)
        {
            // Platform refuses symlink creation.
            return;
        }

        RunErr(
            () => CeremonyLauncher.RunCeremony(new CeremonyRunParams
            {
                PolicyPath = policyFile,
                StatePath = dir.Join("state.json"),
                RequestPath = requestFile,
                ApprovalsPath = approvalsFile,
                OperationPath = operationFile,
                MetricsSnapshot = link,
            }),
            "metrics snapshot is not writable");
    }

    [Fact]
    public void MainEqualsAndRepeatableFlags()
    {
        using var dir = new Fixtures.TempDirectory();
        var keys = PolicyKeys();
        var policyFile = dir.Join("policy.json");
        WriteCanon(policyFile, PolicyObject(keys));
        var report = CeremonyLauncher.MainReport(new[]
        {
            $"--policy={policyFile}",
            "--state=x",
            "--request=y",
            "--approvals=z",
            "--operation=w",
            "--metrics-snapshot=",
            "--result-file=",
        });
        Assert.Equal(2, report.ExitCode);
        var parsed = Canon.Loads(report.StdOut.Trim());
        Assert.False(Field(parsed, "ok").BoolValue);
        Assert.Contains("request is unreadable", Str(parsed, "error"));
    }
}
