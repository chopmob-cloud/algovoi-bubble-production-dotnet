using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

public sealed class AuditLogTests
{
    private static HybridKeyPair OpsKeypair()
    {
        var witness = Section("witness");
        return HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(witness, "classical_seed")),
            Bytes.MustHexToBytes(Str(witness, "pqc_seed")));
    }

    private static Witness WitnessFor(HybridKeyPair keypair, string path) =>
        new(keypair, path, new WitnessOptions { Host = "h-witness", BrokerHost = "h-broker" });

    private static Func<string, long, string, CanonValue> WitnessAnchor(Witness witness) =>
        (stream, sequence, digest) => witness.Anchor(stream, sequence, digest);

    private static Func<CanonValue, bool> WitnessVerifier(Witness witness) =>
        receipt => Witness.VerifyReceiptObject(receipt, witness.Public);

    private static Func<string, long, string, CanonValue> StubAnchor() =>
        (streamId, sequence, digest) => Obj(
            ("stream_id", StrValue(streamId)),
            ("sequence", Int(sequence)),
            ("digest", StrValue(digest)),
            ("anchor_id", StrValue("test-anchor")),
            ("signature", StrValue("verified-by-stub")));

    private static Func<CanonValue, bool> TrueVerifier() => _ => true;

    private static AuditEntry Entry(
        string caller,
        string requestDigest,
        string algorithm = ProductionCommon.ProductionSuite,
        string recordType = "broker_request") =>
        new()
        {
            RecordType = recordType,
            Caller = caller,
            Operation = "sign",
            KeyId = "key-1",
            Algorithm = algorithm,
            RequestDigest = requestDigest,
            Outcome = "ok",
            MessageDigest = string.Empty,
        };

    private static string Repeat(string text, int count) =>
        string.Concat(Enumerable.Repeat(text, count));

    [Fact]
    public void LoadsVerifiesExtends()
    {
        var auditFixture = Section("audit_log");
        using var dir = new Fixtures.TempDirectory();
        var work = dir.Join("audit");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("audit"), work);
        var kp = OpsKeypair();
        var witness = WitnessFor(kp, Path.Combine(work, "witness.json"));
        var streamId = Str(auditFixture, "stream_id");
        var log = new AuditLog(
            Path.Combine(work, "audit.jsonl"),
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorVerifier = WitnessVerifier(witness),
                StreamId = streamId,
                Clock = () => 1002,
            });
        Assert.Equal(streamId, log.StreamId);
        var expectedHead = Field(auditFixture, "head").ArrayValue;
        var (seq, headHash) = log.Head();
        Assert.Equal(expectedHead[0].IntValue, seq);
        Assert.Equal(expectedHead[1].StringValue, headHash);
        var records = log.Verify();
        Assert.Equal(Field(auditFixture, "records"), CanonValue.Array(records));

        var fixtureRecords = Field(auditFixture, "records").ArrayValue;
        var firstPayload = Field(fixtureRecords[0], "payload");
        var algorithm = Str(firstPayload, "algorithm");
        var third = log.Append(Entry("app-c", Repeat("d", 64), algorithm));
        var after = log.Verify();
        Assert.Equal(3, after.Count);
        var payload = Field(after[2], "payload");
        Assert.Equal(3, Field(payload, "sequence").IntValue);
        Assert.Equal(expectedHead[1].StringValue, Str(payload, "previous_hash"));
        Assert.Equal(1002, Field(payload, "timestamp").IntValue);
        Assert.Equal(Field(third, "record_hash"), Field(after[2], "record_hash"));
        var head = witness.Head(streamId);
        Assert.NotNull(head);
        Assert.Equal(3, Field(head!, "sequence").IntValue);
        Assert.Equal(Field(third, "record_hash"), Field(head!, "digest"));

        var errors = Field(auditFixture, "errors");
        var error = Throws<AuditException>(
            () => log.Append(Entry("app-a", Repeat("a", 64), algorithm, "Bad-Type")));
        Assert.Equal(Str(errors, "bad_record_type"), error.Message);
        Assert.IsNotType<AuditAnchorException>(error);
    }

    [Fact]
    public void RefusesRolledBackAndMissingLog()
    {
        var auditFixture = Section("audit_log");
        using var dir = new Fixtures.TempDirectory();
        var kp = OpsKeypair();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var logPath = dir.Join("audit.jsonl");
        var streamId = Str(auditFixture, "stream_id");
        AuditLogOptions Options() => new()
        {
            Anchor = WitnessAnchor(witness),
            AnchorVerifier = WitnessVerifier(witness),
            AnchorOwner = witness,
            StreamId = streamId,
            Clock = () => 1002,
        };

        var log = new AuditLog(logPath, kp, Options());
        var firstPayload = Field(Field(auditFixture, "records").ArrayValue[0], "payload");
        var algorithm = Str(firstPayload, "algorithm");
        foreach (var caller in new[] { "app-a", "app-b", "app-c" })
        {
            log.Append(Entry(caller, Repeat("e", 64), algorithm));
        }

        var witnessHead = witness.Head(streamId);
        Assert.NotNull(witnessHead);
        Assert.Equal(3, Field(witnessHead!, "sequence").IntValue);
        var reloaded = new AuditLog(logPath, kp, Options());
        Assert.Equal(3, reloaded.Verify().Count);

        var raw = File.ReadAllText(logPath);
        var firstLine = raw.Split('\n').First(line => line.Length > 0);
        File.WriteAllText(logPath, firstLine + "\n");
        var rollback = Throws<AuditAnchorException>(() => new AuditLog(logPath, kp, Options()));
        Assert.Equal("audit anchor head does not match local audit head", rollback.Message);

        var missingWitness = WitnessFor(kp, dir.Join("witness-missing.json"));
        var missingPath = dir.Join("missing.jsonl");
        AuditLogOptions MissingOptions() => new()
        {
            Anchor = WitnessAnchor(missingWitness),
            AnchorVerifier = WitnessVerifier(missingWitness),
            AnchorOwner = missingWitness,
            StreamId = streamId,
            Clock = () => 1002,
        };
        var missingLog = new AuditLog(missingPath, kp, MissingOptions());
        missingLog.Append(Entry("app-a", Repeat("a", 64), algorithm));
        File.Delete(missingPath);
        var error = Throws<AuditAnchorException>(() => new AuditLog(missingPath, kp, MissingOptions()));
        Assert.Equal("audit anchor head does not match local audit head", error.Message);
    }

    [Fact]
    public void PendingCleanupFailureKeepsHead()
    {
        var auditFixture = Section("audit_log");
        using var dir = new Fixtures.TempDirectory();
        var kp = OpsKeypair();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var logPath = dir.Join("audit.jsonl");
        var failPending = true;
        var log = new AuditLog(
            logPath,
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorVerifier = WitnessVerifier(witness),
                AnchorOwner = witness,
                StreamId = Str(auditFixture, "stream_id"),
                Clock = () => 1002,
                RemoveFile = path =>
                {
                    if (failPending && path.EndsWith(".pending", StringComparison.Ordinal))
                    {
                        failPending = false;
                        throw new IOException("simulated EPERM");
                    }

                    if (File.Exists(path))
                    {
                        File.Delete(path);
                    }
                },
            });
        var error = Throws<AuditAnchorException>(() => log.Append(Entry("app-a", Repeat("f", 64))));
        Assert.Equal("audit pending anchor file could not be cleared", error.Message);
        Assert.Equal(1, log.Head().Sequence);
        log.Append(Entry("app-b", Repeat("f", 64)));
        Assert.Equal(2, log.Verify().Count);
    }

    [Fact]
    public void AnchorFailureRollsBackAndTamperingDetected()
    {
        var auditFixture = Section("audit_log");
        var errors = Field(auditFixture, "errors");
        using var dir = new Fixtures.TempDirectory();
        var kp = OpsKeypair();
        var logPath = dir.Join("fail.jsonl");
        var log = new AuditLog(
            logPath,
            kp,
            new AuditLogOptions
            {
                Anchor = (_, _, _) => throw new AuditException("anchor down"),
                AnchorVerifier = TrueVerifier(),
                StreamId = "broker-audit",
                Clock = () => 1234,
            });
        var error = Throws<AuditAnchorException>(
            () => log.Append(Entry("app-a", Repeat("a", 64), "bubble-production-v1")));
        Assert.Equal(Str(errors, "anchor_failed"), error.Message);
        Assert.Empty(log.Verify());
        var (seq, head) = log.Head();
        Assert.Equal(Field(errors, "anchor_fail_head").IntValue, seq);
        Assert.Equal(AuditLog.GenesisHash, head);
        Assert.Equal(Field(errors, "anchor_fail_size").IntValue, new FileInfo(logPath).Length);

        var raw = File.ReadAllText(Path.Combine(Fixtures.FixtureDir("audit"), "audit.jsonl"));
        var replaced = raw.Replace("\"sequence\": 2", "\"sequence\": 3", StringComparison.Ordinal);
        var tampered = dir.Join("tampered.jsonl");
        File.WriteAllText(tampered, replaced);
        var tamperedError = Throws<AuditException>(() => new AuditLog(
            tampered,
            kp,
            new AuditLogOptions
            {
                Anchor = (_, _, _) => Obj(),
                AnchorVerifier = TrueVerifier(),
                StreamId = "broker-audit",
            }));
        Assert.Equal(Str(errors, "tampered"), tamperedError.Message);
    }

    [Fact]
    public void RejectsUnsignedForgedAnchorReceiptAndRollsBack()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        var path = dir.Join("audit.jsonl");
        var log = new AuditLog(
            path,
            kp,
            new AuditLogOptions
            {
                Anchor = (streamId, sequence, digest) => Obj(
                    ("stream_id", StrValue(streamId)),
                    ("sequence", Int(sequence)),
                    ("digest", StrValue(digest)),
                    ("anchor_id", StrValue("forged"))),
                Clock = () => 1_700_000_000,
            });
        var error = Throws<AuditAnchorException>(() => log.Append(Entry("app-a", Repeat("ab", 32))));
        Assert.Equal("anchor receipt verification key is unavailable", error.Message);
        Assert.True(!File.Exists(path) || new FileInfo(path).Length == 0);
        Assert.Equal((0L, AuditLog.GenesisHash), log.Head());
    }

    [Fact]
    public void ShapeChecksPrecedePermissiveVerifier()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        var path = dir.Join("audit.jsonl");
        var log = new AuditLog(
            path,
            kp,
            new AuditLogOptions
            {
                Anchor = (streamId, sequence, _) => Obj(
                    ("stream_id", StrValue(streamId)),
                    ("sequence", Int(sequence)),
                    ("digest", StrValue(Repeat("00", 32))),
                    ("anchor_id", StrValue("x"))),
                AnchorVerifier = TrueVerifier(),
                Clock = () => 1_700_000_000,
            });
        var error = Throws<AuditAnchorException>(() => log.Append(Entry("app-a", Repeat("ab", 32))));
        Assert.Equal("anchor receipt digest mismatch", error.Message);
        Assert.True(!File.Exists(path) || new FileInfo(path).Length == 0);
        Assert.False(File.Exists(path + ".pending"));
    }

    [Fact]
    public void PendingRecoveryAcceptsLineAlreadyInLog()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = OpsKeypair();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var path = dir.Join("audit.jsonl");
        AuditLogOptions Options() => new()
        {
            Anchor = WitnessAnchor(witness),
            AnchorVerifier = WitnessVerifier(witness),
            Clock = () => 1,
        };

        var log = new AuditLog(path, kp, Options());
        var record = log.Append(Entry("app-a", Repeat("ab", 32)));
        var digest = Str(record, "record_hash");
        var line = File.ReadAllText(path);
        var pendingPath = dir.Join("audit.jsonl.pending");
        File.WriteAllText(
            pendingPath,
            Canon.Dumps(Obj(
                ("sequence", Int(1)),
                ("digest", StrValue(digest)),
                ("line", StrValue(line)))));
        var restarted = new AuditLog(path, kp, Options());
        Assert.False(File.Exists(pendingPath));
        Assert.Equal((1L, digest), restarted.Head());
        Assert.Single(restarted.Verify());
    }

    [Fact]
    public async Task ConcurrentAppendsSerialise()
    {
        using var dir = new Fixtures.TempDirectory();
        var logPath = dir.Join("audit.jsonl");
        var kp = HybridKeyPair.Generate();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var log = new AuditLog(
            logPath,
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorVerifier = WitnessVerifier(witness),
                StreamId = "broker-audit",
                Clock = () => 1000,
            });
        const int workers = 8;
        const int perWorker = 8;
        var errors = new System.Collections.Concurrent.ConcurrentBag<string>();
        var tasks = new List<Task>();
        for (var worker = 0; worker < workers; worker++)
        {
            var workerIndex = worker;
            tasks.Add(Task.Run(() =>
            {
                for (var i = 0; i < perWorker; i++)
                {
                    var number = (workerIndex * perWorker) + i + 1;
                    try
                    {
                        log.Append(new AuditEntry
                        {
                            RecordType = "broker_request",
                            Caller = "app-a",
                            Operation = "health",
                            KeyId = "key-1",
                            Algorithm = ProductionCommon.ProductionSuite,
                            RequestDigest = number.ToString("x64"),
                            Outcome = "authorized",
                            MessageDigest = string.Empty,
                        });
                    }
                    catch (Exception ex)
                    {
                        errors.Add(ex.Message);
                    }
                }
            }));
        }

        await Task.WhenAll(tasks);
        Assert.True(
            errors.IsEmpty,
            $"concurrent appends produced {errors.Count} errors, first: {errors.FirstOrDefault()}");
        var reopened = new AuditLog(
            logPath,
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorVerifier = WitnessVerifier(witness),
                StreamId = "broker-audit",
                Clock = () => 1000,
            });
        Assert.Equal(workers * perWorker, reopened.Head().Sequence);
        Assert.Equal(workers * perWorker, reopened.Verify().Count);
    }

    [Fact]
    public void RefusesAnchorOwnerHeadErrorAndPanic()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        var logPath = dir.Join("audit.jsonl");
        AuditLogOptions Base() => new()
        {
            Anchor = StubAnchor(),
            AnchorVerifier = TrueVerifier(),
            StreamId = "broker-audit",
            Clock = () => 1000,
        };

        var log = new AuditLog(logPath, kp, Base());
        log.Append(Entry("app-a", 1L.ToString("x64")));
        var withError = Base();
        withError.AnchorOwner = new HeadErrorOwner();
        var error = Throws<AuditAnchorException>(() => new AuditLog(logPath, kp, withError));
        Assert.Equal("audit anchor head could not be read: witness unreadable", error.Message);

        var withPanic = Base();
        withPanic.AnchorOwner = new HeadPanicOwner();
        var panic = Throws<AuditAnchorException>(() => new AuditLog(dir.Join("panic.jsonl"), kp, withPanic));
        Assert.StartsWith("audit anchor head panicked: ", panic.Message, StringComparison.Ordinal);

        var withNone = Base();
        withNone.AnchorOwner = new HeadNoneOwner();
        var none = Throws<AuditAnchorException>(() => new AuditLog(logPath, kp, withNone));
        Assert.Equal("audit anchor has no head for a non-empty local log", none.Message);
    }

    [Fact]
    public void StrictJsonRefusalTaxonomy()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        AuditLogOptions Options() => new()
        {
            Anchor = StubAnchor(),
            AnchorVerifier = TrueVerifier(),
            StreamId = "broker-audit",
        };
        var cases = new (string Body, string Message)[]
        {
            ("   \n", "audit log line 1 is blank"),
            ("{partial\n", "audit log line 1 is not JSON"),
            ("[]\n", "audit log line 1 is not an object"),
            ("null\n", "audit log line 1 is not an object"),
            ("{\"a\":1,\"a\":2}\n", "audit log line 1 is not JSON"),
        };
        for (var index = 0; index < cases.Length; index++)
        {
            var path = dir.Join($"bad-{index}.jsonl");
            File.WriteAllText(path, cases[index].Body);
            var error = Throws<AuditException>(() => new AuditLog(path, kp, Options()));
            Assert.True(error.Message == cases[index].Message, $"case {index}: {error.Message}");
        }
    }

    [Fact]
    public void PendingRefusalTaxonomy()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = HybridKeyPair.Generate();
        AuditLogOptions Options() => new()
        {
            Anchor = StubAnchor(),
            AnchorVerifier = TrueVerifier(),
            StreamId = "broker-audit",
        };
        var path = dir.Join("audit.jsonl");
        var pending = dir.Join("audit.jsonl.pending");
        File.WriteAllText(path, string.Empty);

        var cases = new (string Body, string Message)[]
        {
            ("{partial", "audit pending anchor file is unreadable"),
            ("[]", "audit pending anchor file is malformed"),
            ("{}", "audit pending anchor file is malformed"),
            (
                "{\"digest\":\"" + Repeat("0", 64) + "\",\"line\":\"{}\\n\",\"sequence\":5}",
                "audit pending anchor sequence does not follow local head"
            ),
        };
        for (var index = 0; index < cases.Length; index++)
        {
            File.WriteAllText(pending, cases[index].Body);
            var error = Throws<AuditAnchorException>(() => new AuditLog(path, kp, Options()));
            Assert.True(error.Message == cases[index].Message, $"case {index}: {error.Message}");
            File.Delete(pending);
        }

        var digest = Repeat("1", 64);
        static CanonValue PendingMap(long sequence, string digestText, string line) => Obj(
            ("sequence", Int(sequence)),
            ("digest", StrValue(digestText)),
            ("line", StrValue(line)));

        File.WriteAllText(pending, Canon.Dumps(PendingMap(1, Repeat("2", 64), "notjson\n")));
        Assert.Equal(
            "audit pending anchor line is not JSON",
            Throws<AuditAnchorException>(() => new AuditLog(path, kp, Options())).Message);
        File.Delete(pending);
        File.WriteAllText(pending, Canon.Dumps(PendingMap(1, digest, "{}\n")));
        Assert.Equal(
            "audit pending anchor line does not match digest",
            Throws<AuditAnchorException>(() => new AuditLog(path, kp, Options())).Message);
        File.Delete(pending);

        var log = new AuditLog(path, kp, Options());
        log.Append(Entry("app-a", Repeat("a", 64)));
        Assert.Equal(64, log.Head().Head.Length);
        var line = "{\"record_hash\":\"" + Repeat("3", 64) + "\"}\n";
        File.WriteAllText(pending, Canon.Dumps(PendingMap(1, Repeat("3", 64), line)));
        Assert.Equal(
            "audit pending anchor does not match local head",
            Throws<AuditAnchorException>(() => new AuditLog(path, kp, Options())).Message);
        File.Delete(pending);
    }

    [Fact]
    public void MetricsAndPendingState()
    {
        var kp = OpsKeypair();
        using var dir = new Fixtures.TempDirectory();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var path = dir.Join("audit.jsonl");
        var metrics = new ProductionMetrics();
        var log = new AuditLog(
            path,
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorVerifier = WitnessVerifier(witness),
                Clock = () => 1,
                Metrics = metrics,
            });
        log.Append(Entry("app-a", Repeat("ab", 32)));
        log.Append(Entry("app-a", Repeat("cd", 32)));
        var text = File.ReadAllText(path);
        var lines = text.Split('\n').Where(line => line.Length > 0).ToArray();
        var first = Canon.Loads(lines[0]);
        var payload = ObjWith(Field(first, "payload"), "caller", StrValue("attacker"));
        first = ObjWith(first, "payload", payload);
        File.WriteAllText(path, Canon.Dumps(first) + "\n" + lines[1] + "\n");
        Throws<AuditException>(() => log.Verify());
        File.WriteAllText(path, lines[0] + "\n");
        Throws<AuditException>(() => log.Verify());
        var rendered = metrics.RenderPrometheus();
        Assert.Contains("audit_chain_failures_total{reason=\"audit_chain_failure\"} 2", rendered);

        var before = File.ReadAllBytes(path);
        var failingMetrics = new ProductionMetrics();
        var failing = new AuditLog(
            path,
            kp,
            new AuditLogOptions
            {
                Anchor = (_, _, _) => throw new AuditException("witness unavailable"),
                AnchorVerifier = TrueVerifier(),
                Clock = () => 1,
                Metrics = failingMetrics,
            });
        var error = Throws<AuditAnchorException>(() => failing.Append(Entry("app-a", Repeat("ef", 32))));
        Assert.Equal("audit anchor failed: witness unavailable", error.Message);
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Contains(
            "anchor_failures_total{reason=\"anchor_failure\"} 1",
            failingMetrics.RenderPrometheus());

        var wrongReceipt = new AuditLog(
            path,
            kp,
            new AuditLogOptions
            {
                Anchor = (streamId, sequence, _) => Obj(
                    ("anchor_id", StrValue("w1")),
                    ("stream_id", StrValue(streamId)),
                    ("sequence", Int(sequence)),
                    ("digest", StrValue(Repeat("00", 32)))),
                AnchorVerifier = TrueVerifier(),
                Clock = () => 1,
            });
        Throws<AuditAnchorException>(() => wrongReceipt.Append(Entry("app-a", Repeat("ab", 32))));
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.False(File.Exists(path + ".pending"));
    }

    [Fact]
    public void WitnessReceiptPublicKeyVerifies()
    {
        var kp = OpsKeypair();
        using var dir = new Fixtures.TempDirectory();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var path = dir.Join("audit.jsonl");
        var log = new AuditLog(
            path,
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorPublic = witness.Public,
                Clock = () => 1_700_000_000,
            });
        log.Append(Entry("app-a", Repeat("ab", 32)));
        var head = witness.Head("broker-audit");
        Assert.NotNull(head);
        var receipt = Field(head!, "receipt");
        Assert.True(Witness.VerifyReceipt(receipt, witness.Public));
        log.ReconcileAnchor();

        var wrong = new AuditLog(
            dir.Join("wrong.jsonl"),
            kp,
            new AuditLogOptions
            {
                Anchor = WitnessAnchor(witness),
                AnchorPublic = HybridKeyPair.Generate().Public,
                Clock = () => 1_700_000_000,
            });
        var error = Throws<AuditAnchorException>(() => wrong.Append(Entry("app-a", Repeat("ab", 32))));
        Assert.Equal("anchor receipt signature is invalid", error.Message);
    }

    [Fact]
    public void AppendWriteFailureRollsBack()
    {
        var kp = OpsKeypair();
        using var dir = new Fixtures.TempDirectory();
        var logPath = dir.Join("write-fail.jsonl");
        AuditLog Options() => new(
            logPath,
            kp,
            new AuditLogOptions
            {
                Anchor = StubAnchor(),
                AnchorVerifier = TrueVerifier(),
                StreamId = "broker-audit",
                Clock = () => 1234,
            });
        var log = Options();
        log.Append(Entry("app-a", Repeat("a", 64)));
        var before = File.ReadAllBytes(logPath);

        // On Windows a read-only attribute makes the append open fail before any
        // bytes are written; on Unix the test process runs as root in the gate,
        // so a read-only file is still writable and the append is routed through
        // /dev/full to force the write failure path deterministically.
        if (OperatingSystem.IsWindows())
        {
            var attributes = File.GetAttributes(logPath);
            File.SetAttributes(logPath, attributes | FileAttributes.ReadOnly);
            try
            {
                var error = Throws<AuditException>(() => log.Append(Entry("app-b", Repeat("b", 64))));
                Assert.IsNotType<AuditAnchorException>(error);
            }
            finally
            {
                File.SetAttributes(logPath, attributes);
            }
        }
        else
        {
            var saved = dir.Join("write-fail.saved.jsonl");
            File.Move(logPath, saved);
            File.CreateSymbolicLink(logPath, "/dev/full");
            try
            {
                var error = Throws<AuditException>(() => log.Append(Entry("app-b", Repeat("b", 64))));
                Assert.IsNotType<AuditAnchorException>(error);
            }
            finally
            {
                if (new FileInfo(logPath).LinkTarget is not null)
                {
                    File.Delete(logPath);
                }

                File.Move(saved, logPath);
            }
        }

        Assert.Equal(before, File.ReadAllBytes(logPath));
        Assert.False(File.Exists(logPath + ".pending"));
        var reopened = Options();
        Assert.Single(reopened.Verify());
        reopened.Append(Entry("app-c", Repeat("c", 64)));
        Assert.Equal(2, reopened.Verify().Count);
    }

    [Fact]
    public void RejectsMalformedRecordsAndMissingAnchor()
    {
        using var dir = new Fixtures.TempDirectory();
        var kp = OpsKeypair();
        var witness = WitnessFor(kp, dir.Join("witness.json"));
        var missingAnchor = Assert.Throws<AuditException>(() => new AuditLog(
            dir.Join("a.jsonl"),
            kp,
            new AuditLogOptions()));
        Assert.Equal("audit anchor callback is required", missingAnchor.Message);

        var log = new AuditLog(
            dir.Join("a.jsonl"),
            kp,
            new AuditLogOptions { Anchor = WitnessAnchor(witness), AnchorVerifier = WitnessVerifier(witness) });
        Assert.Equal(
            "record_type must be a lowercase token",
            Throws<AuditException>(() => log.Append(Entry("app-a", Repeat("a", 64), recordType: string.Empty))).Message);
        Assert.Equal(
            "request_digest must be 64 lowercase hex characters",
            Throws<AuditException>(() => log.Append(Entry("app-a", "bad"))).Message);
    }

    private static TErr Throws<TErr>(Action action) where TErr : Exception => Assert.Throws<TErr>(action);

    private sealed class HeadErrorOwner : IAuditHeadOwner
    {
        public CanonValue? Head(string streamId) => throw new WitnessException("witness unreadable");
    }

    private sealed class HeadPanicOwner : IAuditHeadOwner
    {
        public CanonValue? Head(string streamId) => throw new InvalidOperationException("witness panicked");
    }

    private sealed class HeadNoneOwner : IAuditHeadOwner
    {
        public CanonValue? Head(string streamId) => null;
    }
}
