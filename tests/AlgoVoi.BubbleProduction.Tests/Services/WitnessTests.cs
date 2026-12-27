using System.Diagnostics;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class WitnessTests
{
    private static HybridKeyPair OpsKeypair() => KeypairFromSeeds(Section("witness"));

    private static HybridKeyPair KeypairFromSeeds(CanonValue fixture)
    {
        var classical = Bytes.MustHexToBytes(Str(fixture, "classical_seed"));
        var pqc = Bytes.MustHexToBytes(Str(fixture, "pqc_seed"));
        return HybridKeyPair.FromPrivateSeeds(classical, pqc);
    }

    private static WitnessOptions Options() => new()
    {
        Host = "h-witness",
        BrokerHost = "h-broker",
    };

    private static TErr Throws<TErr>(Action action) where TErr : Exception => Assert.Throws<TErr>(action);

    private static string Repeat(string text, int count) =>
        string.Concat(Enumerable.Repeat(text, count));

    [Fact]
    public void InheritedObjectNamesAreNotEntries()
    {
        using var dir = new Fixtures.TempDirectory();
        var witness = new Witness(OpsKeypair(), dir.Join("state.json"), Options());
        Assert.Null(witness.Head("constructor"));
        witness.Anchor("constructor", 1, Repeat("2", 64));
        var head = witness.Head("constructor");
        Assert.NotNull(head);
        Assert.Equal(1, Field(head!, "sequence").IntValue);
        Assert.Null(witness.Head("toString"));
    }

    [Fact]
    public void LiveLockIsNotStolenByAge()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var counter = 0L;
        var witness = new Witness(
            OpsKeypair(),
            statePath,
            new WitnessOptions
            {
                Host = "h-witness",
                BrokerHost = "h-broker",
                Clock = () =>
                {
                    counter++;
                    return DateTimeOffset.FromUnixTimeSeconds(1000 + (counter * 20));
                },
                LockTimeout = 0.2,
                ProcessAlive = _ => true,
            });
        File.WriteAllText(
            dir.Join("state.json.lock.go"),
            "{\"pid\":424242,\"ts\":1,\"token\":\"foreign\"}");
        var error = Throws<WitnessException>(
            () => witness.Anchor("s1", 1, Repeat("3", 64)));
        Assert.Equal("witness state lock could not be acquired", error.Message);
        Assert.IsNotType<WitnessRollbackException>(error);
        Assert.IsNotType<WitnessConflictException>(error);
    }

    [Fact]
    public void EpermLivenessKeepsLockProtected()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var counter = 0L;
        var witness = new Witness(
            OpsKeypair(),
            statePath,
            new WitnessOptions
            {
                Host = "h-witness",
                BrokerHost = "h-broker",
                Clock = () =>
                {
                    counter++;
                    return DateTimeOffset.FromUnixTimeSeconds(1000 + (counter * 20));
                },
                LockTimeout = 0.2,
                ProcessAlive = _ => true,
            });
        File.WriteAllText(
            dir.Join("state.json.lock.go"),
            "{\"pid\":424243,\"ts\":1,\"token\":\"foreign\"}");
        var error = Throws<WitnessException>(
            () => witness.Anchor("s2", 1, Repeat("4", 64)));
        Assert.Equal("witness state lock could not be acquired", error.Message);
    }

    [Fact]
    public async Task FrozenClockLockContentionTimesOutMonotonically()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var witness = new Witness(
            OpsKeypair(),
            statePath,
            new WitnessOptions
            {
                Host = "h-witness",
                BrokerHost = "h-broker",
                Clock = () => DateTimeOffset.FromUnixTimeSeconds(1234),
                LockTimeout = 0.2,
                ProcessAlive = _ => true,
            });
        File.WriteAllText(
            dir.Join("state.json.lock.go"),
            "{\"pid\":424245,\"ts\":1,\"token\":\"foreign\"}");
        var started = Stopwatch.StartNew();
        var error = await Assert.ThrowsAsync<WitnessException>(
            () => Task.Run(() => witness.Anchor("s-frozen", 1, Repeat("8", 64)))
                .WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal("witness state lock could not be acquired", error.Message);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(2), $"frozen-clock lock wait exceeded bound: {started.Elapsed}");
    }

    [Fact]
    public void PreviousProcessWithSamePidLockIsStale()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var witness = new Witness(OpsKeypair(), statePath, Options());
        var lockPath = dir.Join("state.json.lock.go");
        File.WriteAllText(
            lockPath,
            $"{{\"pid\":{Environment.ProcessId},\"ts\":0,\"token\":\"old\",\"proc\":\"another-instance\"}}");
        var receipt = witness.Anchor("s3", 1, Repeat("5", 64));
        Assert.Equal(1, Field(receipt, "sequence").IntValue);
        Assert.False(File.Exists(lockPath));
    }

    [Fact]
    public void LoadsPythonStateAndEnforcesHeads()
    {
        var wf = Section("witness");
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("witness");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("witness"), work);
        var kp = OpsKeypair();
        var witness = new Witness(kp, Path.Combine(work, "state.json"), Options());
        Assert.Equal("Witness(<private key hidden>)", witness.ToString());
        Assert.Equal("witness-1", witness.AnchorId);

        var stream = Str(wf, "stream");
        var head = witness.Head(stream);
        Assert.NotNull(head);
        Assert.Equal(Field(wf, "head"), head!);
        var firstReceipt = Field(wf, "first_receipt");
        Assert.True(Witness.VerifyReceipt(firstReceipt, witness.Public));
        Assert.True(Bool(wf, "verify_first"));
        Assert.Null(witness.Head("no-such-stream"));

        var errors = Field(wf, "errors");
        var d1 = Repeat("1", 64);
        var d2 = Repeat("2", 64);
        var d3 = Repeat("3", 64);
        var d4 = Repeat("4", 64);
        var rollback = Throws<WitnessRollbackException>(() => witness.Anchor("s1", 1, d2));
        Assert.Equal("witness head rollback refused", rollback.Message);
        var gap = Throws<WitnessRollbackException>(() => witness.Anchor("s1", 4, d2));
        Assert.Equal(Str(errors, "gap"), gap.Message);
        Assert.Equal(
            Str(errors, "bad_seq"),
            Throws<WitnessException>(() => witness.Anchor("s1", 0, d1)).Message);
        Assert.Equal(
            Str(errors, "bad_digest"),
            Throws<WitnessException>(() => witness.Anchor("s1", 2, Repeat("zz", 32))).Message);
        var genesis = Throws<WitnessRollbackException>(() => witness.Anchor("s2", 2, d1));
        Assert.Equal(Str(errors, "genesis"), genesis.Message);

        // Torn lock left by a crashed writer must not wedge the witness.
        var lockPath = Path.Combine(work, "state.json.lock.go");
        File.WriteAllText(lockPath, "{partial");
        var r3 = witness.Anchor("s1", 3, d3);
        Assert.False(File.Exists(lockPath));
        Assert.True(Witness.VerifyReceiptObject(r3, witness.Public));
        var again = witness.Anchor("s1", 3, d3);
        Assert.Equal(r3, again);
        var conflict = Throws<WitnessConflictException>(() => witness.Anchor("s1", 3, d4));
        Assert.Equal(Str(errors, "conflict"), conflict.Message);
        var headAfter = witness.Head("s1")!;
        Assert.Equal(3, Field(headAfter, "sequence").IntValue);

        var bad = ObjWith(r3, "digest", StrValue(Repeat("9", 64)));
        Assert.False(Witness.VerifyReceiptObject(bad, witness.Public));
        var statement = Field(r3, "statement");
        var payload = ObjWith(Field(statement, "payload"), "sequence", Int(4));
        var bad2 = ObjWith(r3, "statement", ObjWith(statement, "payload", payload));
        Assert.False(Witness.VerifyReceiptObject(bad2, witness.Public));

        var sameHost = Throws<WitnessException>(() => new Witness(
            kp,
            dir.Join("x.json"),
            new WitnessOptions { Host = "h-broker", BrokerHost = "h-broker." }));
        Assert.Equal("witness must be on a separate host from the broker", sameHost.Message);
        Assert.IsNotType<WitnessRollbackException>(sameHost);
        var badToken = Throws<WitnessException>(() => new Witness(
            kp,
            dir.Join("x.json"),
            new WitnessOptions { Host = "h!w", BrokerHost = "h-broker" }));
        Assert.Equal("witness host must be a bounded token", badToken.Message);
    }

    [Fact]
    public void NullAndDeadLocksAreReclaimed()
    {
        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join("state.json");
        var witness = new Witness(OpsKeypair(), statePath, Options());
        var lockPath = dir.Join("state.json.lock.go");
        File.WriteAllText(lockPath, "null");
        var receipt = witness.Anchor("stream-1", 1, Repeat("2", 64));
        Assert.Equal(1, Field(receipt, "sequence").IntValue);
        Assert.False(File.Exists(lockPath));
        var head = witness.Head("stream-1");
        Assert.NotNull(head);
        Assert.Equal(1, Field(head!, "sequence").IntValue);

        var deadPath = dir.Join("dead.json");
        var dead = new Witness(
            OpsKeypair(),
            deadPath,
            new WitnessOptions
            {
                Host = "h-witness",
                BrokerHost = "h-broker",
                ProcessAlive = _ => false,
            });
        var deadLock = dir.Join("dead.json.lock.go");
        File.WriteAllText(
            deadLock,
            "{\"pid\":424243,\"ts\":1,\"token\":\"foreign\"}");
        dead.Anchor("s", 1, Repeat("3", 64));
        Assert.False(File.Exists(deadLock));
        Assert.False(File.Exists(dir.Join("dead.json.lock.go.reclaim")));
    }

    [Fact]
    public void LockPublishFailureHonoursTimeout()
    {
        if (OperatingSystem.IsWindows())
        {
            // Mirrors the sibling test skip: long-basename limits differ on Windows.
            return;
        }

        using var dir = new Fixtures.TempDirectory();
        var statePath = dir.Join(new string('a', 225));
        var counter = 0L;
        var witness = new Witness(
            OpsKeypair(),
            statePath,
            new WitnessOptions
            {
                Host = "h-witness",
                BrokerHost = "h-broker",
                Clock = () =>
                {
                    counter++;
                    return DateTimeOffset.FromUnixTimeSeconds(1000 + (counter * 20));
                },
                LockTimeout = 0.2,
            });
        var error = Throws<WitnessException>(
            () => witness.Anchor("s1", 1, Repeat("7", 64)));
        Assert.Equal("witness state lock could not be acquired", error.Message);
    }

    [Fact]
    public void MetricsAndOrderedHeads()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        var metrics = new ProductionMetrics();
        var witness = new Witness(
            kp,
            dir.Join("witness.json"),
            new WitnessOptions
            {
                Host = "h-witness",
                BrokerHost = "h-broker",
                KeyId = "witness-1",
                Metrics = metrics,
            });
        var first = witness.Anchor("broker-audit", 1, Repeat("11", 32));
        var second = witness.Anchor("broker-audit", 2, Repeat("22", 32));
        Assert.Equal(1, Field(first, "sequence").IntValue);
        Assert.Equal(Repeat("11", 32), Str(first, "digest"));
        Assert.Equal(2, Field(second, "sequence").IntValue);
        Assert.True(Witness.VerifyReceiptObject(first, witness.Public));
        Assert.True(Witness.VerifyReceipt(first, witness.Public));
        Assert.True(Witness.VerifyReceiptObject(second, witness.Public));
        var head = witness.Head("broker-audit")!;
        Assert.Equal(Repeat("22", 32), Str(head, "digest"));
        var retry = witness.Anchor("broker-audit", 2, Repeat("22", 32));
        Assert.Equal(second, retry);
        Assert.Equal(2, Field(witness.Head("broker-audit")!, "sequence").IntValue);
        var conflict = Throws<WitnessConflictException>(
            () => witness.Anchor("broker-audit", 2, Repeat("33", 32)));
        Assert.Equal("witness head conflict at sequence", conflict.Message);
        var gap = Throws<WitnessRollbackException>(
            () => witness.Anchor("broker-audit", 4, Repeat("44", 32)));
        Assert.Equal("witness sequence gap refused", gap.Message);
        var rendered = metrics.RenderPrometheus();
        Assert.Contains("witness_conflicts_total{reason=\"witness_conflict\"} 1", rendered);
        Assert.Contains("witness_conflicts_total{reason=\"head_conflict\"} 1", rendered);

        var tampered = ObjWith(second, "digest", StrValue(Repeat("99", 32)));
        Assert.False(Witness.VerifyReceiptObject(tampered, witness.Public));
        var other = HybridKeyPair.Generate();
        Assert.False(Witness.VerifyReceiptObject(retry, other.Public));
    }

    [Fact]
    public void PersistsAndValidatesState()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        var path = dir.Join("w.json");
        var first = new Witness(kp, path, Options());
        first.Anchor("s", 1, Repeat("aa", 32));
        var second = new Witness(kp, path, Options());
        var head = second.Head("s");
        Assert.NotNull(head);
        Assert.Equal(1, Field(head!, "sequence").IntValue);
        Throws<WitnessConflictException>(() => second.Anchor("s", 1, Repeat("bb", 32)));

        // A stale instance reloads state under the lock and cannot overwrite.
        var live = new Witness(kp, path, Options());
        var stale = new Witness(kp, path, Options());
        live.Anchor("s", 2, Repeat("22", 32));
        Throws<WitnessConflictException>(() => stale.Anchor("s", 2, Repeat("33", 32)));
        var fresh = new Witness(kp, path, Options());
        var freshHead = fresh.Head("s")!;
        Assert.Equal(2, Field(freshHead, "sequence").IntValue);
        Assert.Equal(Repeat("22", 32), Str(freshHead, "digest"));

        // Host separation normalises case and trailing dots.
        foreach (var (host, broker) in new[]
                 {
                     ("h-broker", "h-broker"),
                     ("H-BROKER", "h-broker"),
                     ("h-broker.", "h-broker"),
                 })
        {
            var error = Throws<WitnessException>(() => new Witness(
                kp,
                dir.Join("case.json"),
                new WitnessOptions { Host = host, BrokerHost = broker }));
            Assert.Equal("witness must be on a separate host from the broker", error.Message);
        }

        var badKeyId = Throws<WitnessException>(() => new Witness(
            kp,
            dir.Join("keyid.json"),
            new WitnessOptions { Host = "h-witness", BrokerHost = "h-broker", KeyId = "bad!" }));
        Assert.Equal("witness key_id must be a bounded token", badKeyId.Message);

        // Malformed anchor inputs.
        var witness = new Witness(kp, path, Options());
        Assert.Equal(
            "stream_id must be a bounded token",
            Throws<WitnessException>(() => witness.Anchor(string.Empty, 1, Repeat("11", 32))).Message);
        Assert.Equal(
            "sequence must be an integer >= 1",
            Throws<WitnessException>(() => witness.Anchor("s", 0, Repeat("11", 32))).Message);
        Assert.Equal(
            "digest must be 64 lowercase hex characters",
            Throws<WitnessException>(() => witness.Anchor("s", 1, "not-a-digest")).Message);
        Assert.Equal(
            "stream_id must be a bounded token",
            Throws<WitnessException>(() => witness.Head("bad!")).Message);

        // Malformed state files.
        var cases = new (string Body, string Message)[]
        {
            ("{partial", "witness state is unreadable"),
            ("[]", "witness state is malformed"),
            ("{\"schema\":\"wrong\",\"streams\":{}}", "witness state is malformed"),
            (
                "{\"schema\":\"bubble-production-witness-v1\",\"streams\":{\"s1\":{\"sequence\":0,\"digest\":\""
                + Repeat("2", 64)
                + "\",\"receipt\":{}}}}",
                "witness state entry is malformed"
            ),
            ("{\"extra\":1,\"schema\":\"bubble-production-witness-v1\",\"streams\":{}}", "witness state is malformed"),
        };
        for (var index = 0; index < cases.Length; index++)
        {
            var statePath = dir.Join($"bad-{index}.json");
            File.WriteAllText(statePath, cases[index].Body);
            var error = Throws<WitnessException>(() => new Witness(kp, statePath, Options()));
            Assert.True(error.Message == cases[index].Message, $"case {index}: {error.Message}");
        }

        Assert.Equal("bubble-production-witness-v1", Witness.WitnessSchema);
        var parsed = Canon.Loads("{\"schema\":\"bubble-production-witness-v1\",\"streams\":{}}");
        Assert.Equal(2, parsed.ObjectValue.Count());
    }

    [Fact]
    public void ProcessAlivePlatformProbe()
    {
        Assert.False(Witness.ProcessAlivePlatform(0));
        Assert.False(Witness.ProcessAlivePlatform(-1));
        Assert.True(Witness.ProcessAlivePlatform(Environment.ProcessId));
    }
}
