using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class EraDestroyTests
{
    private static ReferenceCustodian Sandbox() =>
        new(new ReferenceCustodianOptions { AllowInsecureSandbox = true });

    private static DestroyableEraStore NewStore(string root, EraDestroyCustodian custodian, long? window = null) =>
        new(root, custodian, window);

    private static string ExpectCustodian(EraDestroyException error)
    {
        Assert.Equal(EraDestroyErrorKind.Custodian, error.Kind);
        return error.Message;
    }

    private static string ExpectUnknown(EraDestroyException error)
    {
        Assert.Equal(EraDestroyErrorKind.Unknown, error.Kind);
        return error.Message;
    }

    private static string ExpectDestroyed(EraDestroyException error)
    {
        Assert.Equal(EraDestroyErrorKind.Destroyed, error.Kind);
        return error.Message;
    }

    private static bool ContainsSequence(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0)
        {
            return true;
        }

        if (needle.Length > haystack.Length)
        {
            return false;
        }

        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
            {
                return true;
            }
        }

        return false;
    }

    private static JsonElement ReadIndex(string root)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "index.json")));
        return document.RootElement.Clone();
    }

    private static bool ContainsEra(JsonElement array, long era) =>
        array.EnumerateArray().Any(item => item.GetInt64() == era);

    private class DelegatingCustodian : EraDestroyCustodian
    {
        protected readonly ReferenceCustodian Inner;

        public DelegatingCustodian(ReferenceCustodian inner)
        {
            Inner = inner;
        }

        public virtual IReadOnlyList<string> Capabilities() => Inner.Capabilities();

        public virtual void Create(byte[] storeId, long era) => Inner.Create(storeId, era);

        public virtual byte[] Seal(byte[] storeId, long era, byte[] plaintext, long epoch, byte[] habitat) =>
            Inner.Seal(storeId, era, plaintext, epoch, habitat);

        public virtual byte[] Open(byte[] storeId, long era, byte[] blob, long epoch, byte[] habitat) =>
            Inner.Open(storeId, era, blob, epoch, habitat);

        public virtual bool Destroy(byte[] storeId, long era) => Inner.Destroy(storeId, era);

        public virtual string Status(byte[] storeId, long era) => Inner.Status(storeId, era);

        public virtual void Close() => Inner.Close();
    }

    private sealed class MissingCapabilityCustodian : DelegatingCustodian
    {
        public MissingCapabilityCustodian(ReferenceCustodian inner) : base(inner)
        {
        }

        public override IReadOnlyList<string> Capabilities() => ["era-bound-key"];
    }

    private sealed class FlakyCustodian : DelegatingCustodian
    {
        private volatile bool _failDestroy;
        private readonly long _failEra;

        public FlakyCustodian(ReferenceCustodian inner, bool failDestroy, long failEra) : base(inner)
        {
            _failDestroy = failDestroy;
            _failEra = failEra;
        }

        public bool FailDestroy
        {
            get => _failDestroy;
            set => _failDestroy = value;
        }

        public override bool Destroy(byte[] storeId, long era)
        {
            if (_failDestroy)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Custodian, "custodian refused");
            }

            if (_failEra != 0 && era == _failEra)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Custodian, "custodian refused era 1");
            }

            return base.Destroy(storeId, era);
        }
    }

    private sealed class UnconfirmedCustodian : DelegatingCustodian
    {
        public UnconfirmedCustodian(ReferenceCustodian inner) : base(inner)
        {
        }

        public override bool Destroy(byte[] storeId, long era) => false;

        public override string Status(byte[] storeId, long era) => EraDestroy.StatusUnknown;
    }

    private sealed class LyingDestroyCustodian : DelegatingCustodian
    {
        public LyingDestroyCustodian(ReferenceCustodian inner) : base(inner)
        {
        }

        public override bool Destroy(byte[] storeId, long era) => true;
    }

    private sealed class PendingStatusCustodian : DelegatingCustodian
    {
        private readonly bool _aliveAsPending;

        public PendingStatusCustodian(ReferenceCustodian inner, bool aliveAsPending) : base(inner)
        {
            _aliveAsPending = aliveAsPending;
        }

        public override string Status(byte[] storeId, long era)
        {
            if (_aliveAsPending)
            {
                return EraDestroy.StatusPending;
            }

            var status = base.Status(storeId, era);
            return status == EraDestroy.StatusAlive ? EraDestroy.StatusPending : status;
        }
    }

    private sealed class UnknownStatusCustodian : DelegatingCustodian
    {
        public bool RaiseUnknown { get; set; }

        public UnknownStatusCustodian(ReferenceCustodian inner) : base(inner)
        {
        }

        public override string Status(byte[] storeId, long era)
        {
            if (RaiseUnknown)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Unknown, "key reported lost");
            }

            return base.Status(storeId, era);
        }
    }

    private sealed class UnknownAfterDestroyCustodian : DelegatingCustodian
    {
        public UnknownAfterDestroyCustodian(ReferenceCustodian inner) : base(inner)
        {
        }

        public override string Status(byte[] storeId, long era)
        {
            var status = base.Status(storeId, era);
            return status == EraDestroy.StatusDestroyed ? EraDestroy.StatusUnknown : status;
        }
    }

    private sealed class UnknownOnDestroyCustodian : DelegatingCustodian
    {
        public UnknownOnDestroyCustodian(ReferenceCustodian inner) : base(inner)
        {
        }

        public override bool Destroy(byte[] storeId, long era) =>
            throw new EraDestroyException(EraDestroyErrorKind.Unknown, "key reported lost");
    }

    [Fact]
    public void ReferenceCustodianRequiresSandboxFlag()
    {
        var error = Assert.Throws<EraDestroyException>(() =>
            new ReferenceCustodian(new ReferenceCustodianOptions()));
        Assert.True(error.IsCustodian);
        Assert.Contains("test double", error.Message);
        var custodian = Sandbox();
        var capabilities = custodian.Capabilities();
        Assert.Contains("terminal-destroy", capabilities);
        Assert.Contains("era-bound-key", capabilities);
        Assert.Contains("terminal-destroy", EraDestroy.RequiredCapabilities);
        Assert.Contains("era-bound-key", EraDestroy.RequiredCapabilities);
        custodian.Close();
    }

    [Fact]
    public void StoreRefusesUnsupportedCustodian()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        var missing = new MissingCapabilityCustodian(Sandbox());
        var error = Assert.Throws<EraDestroyException>(() => NewStore(root, missing, null));
        Assert.Equal(EraDestroyErrorKind.Unsupported, error.Kind);
        Assert.Contains("terminal-destroy", error.Message);

        var custodian = Sandbox();
        var windowError = Assert.Throws<EraDestroyException>(() => NewStore(root, custodian, 0));
        Assert.Equal("window must be an integer >= 1", windowError.Message);
        var store = NewStore(root, custodian, null);
        Assert.Equal(64, store.Window);
    }

    [Fact]
    public void StoreSealOpenDestroyAndIdempotentDestroy()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        var storeId = store.StoreId();
        Assert.Equal(32, storeId.Length);
        store.Create(1);
        var plaintext = Bytes.Utf8("terminal secret");
        var blob = store.Seal(1, plaintext, 1, habitat);
        Assert.Equal(plaintext, store.Open(1, blob, 1, habitat));
        Assert.Equal(EraDestroy.StatusAlive, store.Status(1));
        Assert.Equal(new long[] { 1 }, store.Eras());
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store.Open(1, blob, 1, Bytes.Utf8("other"))));
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store.Open(1, blob, 2, habitat)));
        var raw = File.ReadAllBytes(Path.Combine(root, "index.json"));
        Assert.False(ContainsSequence(raw, plaintext));
        Assert.True(store.Destroy(1));
        Assert.False(store.Destroy(1));
        Assert.Equal(EraDestroy.StatusDestroyed, store.Status(1));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() => store.Open(1, blob, 1, habitat)));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            store.Seal(1, Bytes.Utf8("x"), 1, habitat)));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() => store.Create(1)));
        Assert.Empty(store.Eras());
    }

    [Fact]
    public void StoreIndependentIdsAndCrossOpenRefused()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var habitat = Bytes.Utf8("habitat-a");
        var store = NewStore(temp.Join("one"), custodian, 3);
        var other = NewStore(temp.Join("two"), custodian, 3);
        var id1 = store.StoreId();
        var id2 = other.StoreId();
        Assert.False(id1.SequenceEqual(id2));
        store.Create(7);
        var blob = store.Seal(7, Bytes.Utf8("terminal era payload"), 1, habitat);
        other.Create(7);
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            other.Open(7, blob, 1, habitat)));
    }

    [Fact]
    public void StoreUnknownAndDuplicateEra()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(1);
        var duplicate = Assert.Throws<EraDestroyException>(() => store.Create(1));
        Assert.Equal("era already exists", duplicate.Message);
        _ = ExpectUnknown(Assert.Throws<EraDestroyException>(() =>
            store.Open(9, Bytes.Utf8("blob"), 1, habitat)));
        _ = ExpectUnknown(Assert.Throws<EraDestroyException>(() =>
            store.Seal(9, Bytes.Utf8("x"), 1, habitat)));
        _ = ExpectUnknown(Assert.Throws<EraDestroyException>(() => store.Destroy(9)));
        Assert.Equal(EraDestroy.StatusUnknown, store.Status(9));
    }

    [Fact]
    public void StoreTamperedBlobAndWrongEraRefused()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(7);
        var blob = store.Seal(7, Bytes.Utf8("terminal era payload"), 1, habitat);
        var bad = (byte[])blob.Clone();
        bad[0] ^= 1;
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store.Open(7, bad, 1, habitat)));
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store.Open(7, blob[..^1], 1, habitat)));
        store.Create(8);
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store.Open(8, blob, 1, habitat)));
    }

    [Fact]
    public void StoreBackupCannotResurrectDestroyedEra()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        var indexPath = Path.Combine(root, "index.json");
        store.Create(2);
        var blob = store.Seal(2, Bytes.Utf8("backup secret"), 2, habitat);
        var backup = File.ReadAllBytes(indexPath);
        Assert.True(store.Destroy(2));
        File.WriteAllBytes(indexPath, backup);
        var restored = NewStore(root, custodian, 3);
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            restored.Open(2, blob, 2, habitat)));
        Assert.Equal(EraDestroy.StatusDestroyed, restored.Status(2));
        Assert.False(restored.Destroy(2));
        var parsed = ReadIndex(root);
        Assert.True(ContainsEra(parsed.GetProperty("destroyed"), 2));
        Assert.False(ContainsEra(parsed.GetProperty("eras"), 2));
    }

    [Fact]
    public void StoreStatusRepairsTombstoneAfterBackupRestore()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        var indexPath = Path.Combine(root, "index.json");
        store.Create(7);
        var blob = store.Seal(7, Bytes.Utf8("terminal era payload"), 1, habitat);
        var backup = File.ReadAllBytes(indexPath);
        Assert.True(store.Destroy(7));
        File.WriteAllBytes(indexPath, backup);
        var restored = NewStore(root, custodian, 3);
        Assert.Equal(EraDestroy.StatusDestroyed, restored.Status(7));
        Assert.Empty(restored.Eras());
        var parsed = ReadIndex(root);
        Assert.True(ContainsEra(parsed.GetProperty("destroyed"), 7));
        Assert.False(ContainsEra(parsed.GetProperty("eras"), 7));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            restored.Open(7, blob, 1, habitat)));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() => restored.Create(7)));
    }

    [Fact]
    public void StoreWrongCustodianDoesNotBrickLiveEra()
    {
        var owner = Sandbox();
        var other = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var habitat = Bytes.Utf8("habitat-a");
        var store = NewStore(root, owner, 3);
        store.Create(3);
        var plaintext = Bytes.Utf8("still alive");
        var blob = store.Seal(3, plaintext, 3, habitat);
        var wrong = NewStore(root, other, 3);
        Assert.Equal(EraDestroy.StatusUnknown, wrong.Status(3));
        Assert.Empty(wrong.Eras());
        var parsed = ReadIndex(root);
        Assert.False(ContainsEra(parsed.GetProperty("destroyed"), 3));
        Assert.Equal(EraDestroy.StatusAlive, store.Status(3));
        Assert.Equal(plaintext, store.Open(3, blob, 3, habitat));
        Assert.True(store.Destroy(3));
    }

    [Fact]
    public void StoreRolledBackIndexStillDestroysHiddenEra()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        var indexPath = Path.Combine(root, "index.json");
        store.Create(4);
        var backup = File.ReadAllBytes(indexPath);
        store.Create(5);
        var blob = store.Seal(5, Bytes.Utf8("hidden"), 5, habitat);
        File.WriteAllBytes(indexPath, backup);
        var restored = NewStore(root, custodian, 3);
        Assert.Equal(EraDestroy.StatusUnknown, restored.Status(5));
        Assert.True(restored.Destroy(5));
        Assert.Equal(EraDestroy.StatusDestroyed, restored.Status(5));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            restored.Open(5, blob, 5, habitat)));
    }

    [Fact]
    public void StoreUnlistedEraPendingInCustodianCanBeDestroyed()
    {
        var custodian = new PendingStatusCustodian(Sandbox(), false);
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        var indexPath = Path.Combine(root, "index.json");
        store.Create(1);
        var backup = File.ReadAllBytes(indexPath);
        store.Create(9);
        var blob9 = store.Seal(9, Bytes.Utf8("nine"), 1, habitat);
        File.WriteAllBytes(indexPath, backup);
        var restored = NewStore(root, custodian, 3);
        Assert.Equal(EraDestroy.StatusUnknown, restored.Status(9));
        Assert.True(restored.Destroy(9));
        Assert.Equal(EraDestroy.StatusDestroyed, restored.Status(9));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            restored.Open(9, blob9, 1, habitat)));
    }

    [Fact]
    public void StoreFailedDestroyStaysPendingAndRetries()
    {
        var custodian = new FlakyCustodian(Sandbox(), true, 0);
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(7);
        var blob = store.Seal(7, Bytes.Utf8("pending guard"), 7, habitat);
        var error = Assert.Throws<EraDestroyException>(() => store.Destroy(7));
        Assert.Equal("custodian destroy failed", ExpectCustodian(error));
        Assert.Equal(EraDestroy.StatusPending, store.Status(7));
        var pending = Assert.Throws<EraDestroyException>(() => store.Open(7, blob, 7, habitat));
        Assert.Equal(EraDestroyErrorKind.Pending, pending.Kind);
        custodian.FailDestroy = false;
        Assert.True(store.Destroy(7));
        Assert.Equal(EraDestroy.StatusDestroyed, store.Status(7));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            store.Open(7, blob, 7, habitat)));
    }

    [Fact]
    public void StoreUnconfirmedDestroyStaysPending()
    {
        var custodian = new UnconfirmedCustodian(Sandbox());
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(8);
        store.Seal(8, Bytes.Utf8("unconfirmed"), 8, habitat);
        var message = ExpectCustodian(Assert.Throws<EraDestroyException>(() => store.Destroy(8)));
        Assert.Contains("did not confirm destruction", message);
        Assert.Equal(EraDestroy.StatusPending, store.Status(8));
        Assert.Empty(store.Eras());
    }

    [Fact]
    public void StoreLyingDestroyOnlyRefused()
    {
        var custodian = new LyingDestroyCustodian(Sandbox());
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        store.Create(1);
        var message = ExpectCustodian(Assert.Throws<EraDestroyException>(() => store.Destroy(1)));
        Assert.Contains("did not report the era as destroyed", message);
        Assert.Equal(EraDestroy.StatusPending, store.Status(1));
    }

    [Fact]
    public void StoreDestroyWithStatusUnknownAfterSuccess()
    {
        var custodian = new UnknownAfterDestroyCustodian(Sandbox());
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(1);
        var blob = store.Seal(1, Bytes.Utf8("x"), 1, habitat);
        Assert.True(store.Destroy(1));
        Assert.Equal(EraDestroy.StatusDestroyed, store.Status(1));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() =>
            store.Open(1, blob, 1, habitat)));
    }

    [Fact]
    public void StoreInconsistentCustodianLeavesPending()
    {
        var custodian = new UnknownOnDestroyCustodian(Sandbox());
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        store.Create(1);
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() => store.Destroy(1)));
        Assert.Equal(EraDestroy.StatusPending, store.Status(1));
    }

    [Fact]
    public void StoreStatusCustodianPendingMapped()
    {
        var custodian = new PendingStatusCustodian(Sandbox(), true);
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        store.Create(1);
        Assert.Equal(EraDestroy.StatusPending, store.Status(1));
        _ = store.Eras();
    }

    [Fact]
    public void StoreStatusUnknownDoesNotTombstone()
    {
        var custodian = new UnknownStatusCustodian(Sandbox());
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        store.Create(1);
        custodian.RaiseUnknown = true;
        Assert.Equal(EraDestroy.StatusUnknown, store.Status(1));
        Assert.Empty(store.Eras());
        var parsed = ReadIndex(root);
        Assert.False(ContainsEra(parsed.GetProperty("destroyed"), 1));
        Assert.True(ContainsEra(parsed.GetProperty("eras"), 1));
        custodian.RaiseUnknown = false;
        Assert.Equal(EraDestroy.StatusAlive, store.Status(1));
    }

    [Fact]
    public void StorePruneDestroysOnlyOldEras()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 2);
        var habitat = Bytes.Utf8("habitat-a");
        foreach (var era in new long[] { 1, 2, 3, 4 })
        {
            store.Create(era);
        }

        var blob3 = store.Seal(3, Bytes.Utf8("three"), 1, habitat);
        Assert.Equal(new long[] { 1, 2 }, store.Prune(5));
        Assert.Equal(new long[] { 3, 4 }, store.Eras());
        Assert.Equal(Bytes.Utf8("three"), store.Open(3, blob3, 1, habitat));
        Assert.Equal(EraDestroy.StatusDestroyed, store.Status(1));
        Assert.Empty(store.Prune(2));
        Assert.Equal(
            "current must be a non-negative integer",
            Assert.Throws<EraDestroyException>(() => store.Prune(-1)).Message);
    }

    [Fact]
    public void StorePruneContinuesPastStuckEraAndReports()
    {
        var custodian = new FlakyCustodian(Sandbox(), false, 1);
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 2);
        foreach (var era in new long[] { 1, 2, 3 })
        {
            store.Create(era);
        }

        var error = Assert.Throws<EraDestroyException>(() => store.Prune(5));
        Assert.Equal(EraDestroyErrorKind.PruneIncomplete, error.Kind);
        var detail = error.PruneDetail;
        Assert.NotNull(detail);
        Assert.Equal(new long[] { 2 }, detail!.Destroyed);
        Assert.Single(detail.Failures);
        Assert.True(detail.Failures.ContainsKey(1));
        Assert.Equal("prune incomplete: destroyed 2; failed 1 (CustodianError)", detail.Message);
        Assert.Equal(EraDestroy.StatusPending, store.Status(1));
        Assert.Equal(EraDestroy.StatusDestroyed, store.Status(2));
        Assert.Equal(new long[] { 3 }, store.Eras());
    }

    [Fact]
    public void StoreValidationAndCorruptIndex()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(1);
        foreach (var bad in new long[] { 0, -1 })
        {
            Assert.Equal(
                "era must be an integer in [1, 2**64 - 1]",
                Assert.Throws<EraDestroyException>(() => store.Create(bad)).Message);
            Assert.Equal(
                "era must be an integer in [1, 2**64 - 1]",
                Assert.Throws<EraDestroyException>(() => store.Open(bad, Bytes.Utf8("blob"), 1, habitat)).Message);
        }

        Assert.Equal(
            "epoch must be an integer in [1, MAX_EPOCH]",
            Assert.Throws<EraDestroyException>(() => store.Seal(1, Bytes.Utf8("x"), 0, habitat)).Message);
        var indexPath = Path.Combine(root, "index.json");
        File.WriteAllText(indexPath, "{not json");
        Assert.Equal("store index is corrupt", Assert.Throws<EraDestroyException>(() => store.Eras()).Message);
        var zeros = new string('0', 64);
        var badIndexes = new (string Raw, string Message)[]
        {
            (
                "{\"version\":1,\"store_id\":\"abc\",\"eras\":[],\"destroyed\":[],\"pending\":[]}",
                "store index has an invalid store_id"),
            (
                $"{{\"version\":2,\"store_id\":\"{zeros}\",\"eras\":[],\"destroyed\":[],\"pending\":[]}}",
                "store index has an unsupported version"),
            (
                $"{{\"version\":1,\"store_id\":\"{zeros}\",\"eras\":[1],\"destroyed\":[1],\"pending\":[]}}",
                "store index has inconsistent era sets"),
            (
                $"{{\"version\":1,\"store_id\":\"{zeros}\",\"eras\":[],\"destroyed\":[],\"pending\":[1]}}",
                "store index has inconsistent era sets"),
            (
                $"{{\"version\":1,\"store_id\":\"{zeros}\",\"eras\":[1,1],\"destroyed\":[],\"pending\":[]}}",
                "store index field eras has a duplicate"),
            ("[]", "store index has an unsupported version"),
        };
        foreach (var (raw, message) in badIndexes)
        {
            File.WriteAllText(indexPath, raw);
            Assert.Equal(message, Assert.Throws<EraDestroyException>(() => store.Eras()).Message);
        }
    }

    [Fact]
    public void StoreSymlinkRootRefused()
    {
        using var temp = new Fixtures.TempDirectory();
        var target = temp.Join("target");
        Directory.CreateDirectory(target);
        var link = temp.Join("link");
        try
        {
            Directory.CreateSymbolicLink(link, target);
        }
        catch (Exception)
        {
            return;
        }

        var custodian = Sandbox();
        var error = Assert.Throws<EraDestroyException>(() => NewStore(link, custodian, null));
        Assert.Equal("store root must not be a symlink", error.Message);
    }

    [Fact]
    public void StoreClosedCustodianRefusesCalls()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var habitat = Bytes.Utf8("habitat-a");
        var store = NewStore(temp.Path, custodian, 3);
        store.Create(1);
        var blob = store.Seal(1, Bytes.Utf8("x"), 1, habitat);
        var storeId = store.StoreId();
        custodian.Close();
        custodian.Close();
        Assert.Equal(
            "custodian is closed",
            ExpectCustodian(Assert.Throws<EraDestroyException>(() => custodian.Status(storeId, 1))));
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() => store.Open(1, blob, 1, habitat)));
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store.Seal(1, Bytes.Utf8("x"), 1, habitat)));
    }

    [Fact]
    public void ReferenceCustodianValidationAndSealFormat()
    {
        var custodian = Sandbox();
        var id = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var habitat = Bytes.Utf8("habitat-a");
        Assert.Equal(
            "store_id must be exactly 32 bytes",
            Assert.Throws<EraDestroyException>(() => custodian.Create(Bytes.Utf8("short"), 1)).Message);
        _ = ExpectUnknown(Assert.Throws<EraDestroyException>(() => custodian.Destroy(new byte[32], 1)));
        Assert.Equal(
            "era must be an integer in [1, 2**64 - 1]",
            Assert.Throws<EraDestroyException>(() => custodian.Create(id, 0)).Message);
        custodian.Create(id, 1);
        custodian.Create(id, 1);
        var badEpoch = Assert.Throws<EraDestroyException>(() =>
            custodian.Seal(id, 1, Bytes.Utf8("x"), 0, habitat));
        Assert.StartsWith("seal refused: ", ExpectCustodian(badEpoch));
        Assert.Equal(
            "open refused: blob is not a valid era-destroy seal",
            ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
                custodian.Open(id, 1, Bytes.Utf8("short"), 1, habitat))));
        var blob = custodian.Seal(id, 1, Bytes.Utf8("payload"), 1, habitat);
        var magic = Encoding.ASCII.GetBytes("BUBBLE-ERA-DESTROY-V1\0");
        Assert.True(blob.AsSpan(0, magic.Length).SequenceEqual(magic));
        var tampered = (byte[])blob.Clone();
        tampered[magic.Length + 12] ^= 1;
        Assert.Equal(
            "open refused: decryption failed",
            ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
                custodian.Open(id, 1, tampered, 1, habitat))));
        var emptyBlob = custodian.Seal(id, 1, [], 1, habitat);
        Assert.Empty(custodian.Open(id, 1, emptyBlob, 1, habitat));
        Assert.True(custodian.Destroy(id, 1));
        Assert.False(custodian.Destroy(id, 1));
        _ = ExpectDestroyed(Assert.Throws<EraDestroyException>(() => custodian.Create(id, 1)));
        Assert.Equal(EraDestroy.StatusDestroyed, custodian.Status(id, 1));
        Assert.Equal(EraDestroy.StatusUnknown, custodian.Status(id, 2));
    }

    [Fact]
    public async Task StoreConcurrentOperations()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Path, custodian, 3);
        var habitat = Bytes.Utf8("habitat-a");
        store.Create(7);
        var errors = new ConcurrentBag<string>();
        var tasks = Enumerable.Range(0, 4).Select(n => Task.Run(() =>
        {
            var era = 100L + n;
            var plaintext = Bytes.Utf8($"p{n}");
            try
            {
                store.Create(era);
                var blob = store.Seal(era, plaintext, 1, habitat);
                var opened = store.Open(era, blob, 1, habitat);
                if (!opened.SequenceEqual(plaintext))
                {
                    errors.Add("round trip mismatch");
                    return;
                }

                if (!store.Destroy(era))
                {
                    errors.Add("destroy failed");
                }
            }
            catch (Exception error)
            {
                errors.Add(error.Message);
            }
        })).ToArray();
        await Task.WhenAll(tasks);
        Assert.True(errors.IsEmpty, $"concurrent errors: {string.Join("; ", errors)}");
        Assert.Equal(new long[] { 7 }, store.Eras());
    }

    [Fact]
    public void TerminalVaultCoreInteractionCopiedStoreAndExplicitEpoch()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var dir = temp.Join("store");
        var store = NewStore(dir, custodian, 2);
        foreach (var era in new long[] { 1, 2, 3 })
        {
            store.Create(era);
            store.Seal(era, Bytes.Utf8($"era-{era}"), era, Bytes.Utf8("h"));
        }

        Assert.Empty(store.Prune(3));
        var copied = temp.Join("copied");
        Fixtures.CopyDirAll(dir, copied);
        var copiedStore = NewStore(copied, custodian, 2);
        byte[] blob;
        try
        {
            blob = copiedStore.Seal(9, Bytes.Utf8("scratch"), 9, Bytes.Utf8("h"));
        }
        catch (EraDestroyException)
        {
            copiedStore.Create(9);
            blob = copiedStore.Seal(9, Bytes.Utf8("scratch"), 9, Bytes.Utf8("h"));
        }

        Assert.Equal(Bytes.Utf8("scratch"), copiedStore.Open(9, blob, 9, Bytes.Utf8("h")));
        Assert.Equal(new long[] { 1, 2, 3 }, store.Prune(10));

        using var temp2 = new Fixtures.TempDirectory();
        var store2 = NewStore(temp2.Path, Sandbox(), 3);
        store2.Create(1);
        var blob2 = store2.Seal(1, Bytes.Utf8("secret"), 2, Bytes.Utf8("h"));
        Assert.Equal(Bytes.Utf8("secret"), store2.Open(1, blob2, 2, Bytes.Utf8("h")));
        _ = ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
            store2.Open(1, blob2, 1, Bytes.Utf8("h"))));
    }

    [Fact]
    public void StoreHoldsNoKeyMaterial()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var plaintext = Bytes.Utf8("terminal secret");
        store.Create(1);
        var blob = store.Seal(1, plaintext, 1, Bytes.Utf8("h"));
        var magic = Encoding.ASCII.GetBytes("BUBBLE-ERA-DESTROY-V1\0");
        Assert.Equal(magic.Length + 12 + 16 + plaintext.Length, blob.Length);
        var storeId = store.StoreId();
        var rawKey = custodian.PeekStoredKey(storeId, 1);
        Assert.NotNull(rawKey);
        Assert.Equal(32, rawKey!.Length);
        var indexPath = Path.Combine(root, "index.json");
        var indexRaw = File.ReadAllBytes(indexPath);
        Assert.False(ContainsSequence(indexRaw, rawKey));
        Assert.False(ContainsSequence(indexRaw, plaintext));
        var text = Encoding.UTF8.GetString(indexRaw);
        Assert.DoesNotContain(Bytes.BytesToHex(rawKey), text);
        Assert.DoesNotContain("vault_key", text);
        Assert.DoesNotContain("key", text);
        var parsedCanon = Canon.Loads(text);
        Assert.Equal(
            new[] { "destroyed", "eras", "pending", "store_id", "version" },
            parsedCanon.ObjectValue.Keys.ToArray());
        foreach (var entry in Directory.EnumerateFileSystemEntries(root))
        {
            var raw = File.ReadAllBytes(entry);
            Assert.False(ContainsSequence(raw, rawKey));
            var entryText = Encoding.UTF8.GetString(raw);
            Assert.DoesNotContain(Bytes.BytesToHex(rawKey), entryText);
            Assert.DoesNotContain(Bytes.BytesToHex(plaintext), entryText);
        }
    }

    [Fact]
    public void DestroyWhenCustodianKeyLostLeavesPending()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Join("store"), custodian, 3);
        store.Create(7);
        var blob = store.Seal(7, Bytes.Utf8("orphaned"), 7, Bytes.Utf8("h"));
        var storeId = store.StoreId();
        custodian.RemoveStoredKey(storeId, 7);
        var message = ExpectCustodian(Assert.Throws<EraDestroyException>(() => store.Destroy(7)));
        Assert.Contains("did not confirm destruction", message);
        Assert.Equal(EraDestroy.StatusPending, store.Status(7));
        var pending = Assert.Throws<EraDestroyException>(() => store.Open(7, blob, 7, Bytes.Utf8("h")));
        Assert.Equal(EraDestroyErrorKind.Pending, pending.Kind);
    }

    [Fact]
    public void ClosedCustodianWipesKeysAndRefuses()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var store = NewStore(temp.Join("store"), custodian, 3);
        store.Create(1);
        var blob = store.Seal(1, Bytes.Utf8("x"), 1, Bytes.Utf8("h"));
        var storeId = store.StoreId();
        Assert.Equal(1, custodian.StoredKeyCount);
        custodian.Close();
        Assert.Equal(0, custodian.StoredKeyCount);
        Assert.Equal(
            "custodian is closed",
            ExpectCustodian(Assert.Throws<EraDestroyException>(() => custodian.Status(storeId, 1))));
        Assert.Equal(
            "custodian open failed",
            ExpectCustodian(Assert.Throws<EraDestroyException>(() => store.Open(1, blob, 1, Bytes.Utf8("h")))));
        Assert.Equal(
            "custodian seal failed",
            ExpectCustodian(Assert.Throws<EraDestroyException>(() =>
                store.Seal(1, Bytes.Utf8("x"), 1, Bytes.Utf8("h")))));
    }

    [Fact]
    public void FailedCreateIndexSaveCanBeRetried()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        var indexPath = Path.Combine(root, "index.json");
        var attempts = 0;
        store.SetSaveOverride(index =>
        {
            var attempt = Interlocked.Increment(ref attempts);
            if (attempt == 1)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    "simulated create save failure");
            }

            DestroyableEraStore.SaveIndexFile(indexPath, index);
        });
        var error = Assert.Throws<EraDestroyException>(() => store.Create(1));
        Assert.Contains("simulated create save failure", error.Message);
        Assert.Equal(1, attempts);
        store.Create(1);
        Assert.Equal(2, attempts);
        var blob = store.Seal(1, Bytes.Utf8("adopted key"), 1, Bytes.Utf8("h"));
        Assert.Equal(Bytes.Utf8("adopted key"), store.Open(1, blob, 1, Bytes.Utf8("h")));
    }

    [Fact]
    public void FinalIndexSaveFailureLeavesDestroyPendingAndRetryable()
    {
        var custodian = Sandbox();
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = NewStore(root, custodian, 3);
        store.Create(7);
        var blob = store.Seal(7, Bytes.Utf8("retry destroy"), 7, Bytes.Utf8("h"));
        var indexPath = Path.Combine(root, "index.json");
        var attempts = 0;
        store.SetSaveOverride(index =>
        {
            var attempt = Interlocked.Increment(ref attempts);
            if (attempt == 2)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    "simulated final save failure");
            }

            DestroyableEraStore.SaveIndexFile(indexPath, index);
        });
        var error = Assert.Throws<EraDestroyException>(() => store.Destroy(7));
        Assert.Contains("simulated final save failure", error.Message);
        Assert.Equal(EraDestroy.StatusPending, store.Status(7));
        var pending = Assert.Throws<EraDestroyException>(() => store.Open(7, blob, 7, Bytes.Utf8("h")));
        Assert.Equal(EraDestroyErrorKind.Pending, pending.Kind);
        Assert.False(store.Destroy(7));
        Assert.Equal(EraDestroy.StatusDestroyed, store.Status(7));
        var destroyed = Assert.Throws<EraDestroyException>(() =>
            store.Open(7, blob, 7, Bytes.Utf8("h")));
        Assert.Equal(EraDestroyErrorKind.Destroyed, destroyed.Kind);
    }
}
