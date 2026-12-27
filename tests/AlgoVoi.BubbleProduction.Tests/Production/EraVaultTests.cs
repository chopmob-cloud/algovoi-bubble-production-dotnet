using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class EraVaultTests
{
    private static (byte[][] Shards, CustodyMetadata Metadata) VaultSetup()
    {
        var c = Section("era_custody");
        var shards = Field(c, "shards").ArrayValue
            .Select(item => Bytes.HexToBytes(item.StringValue))
            .ToArray();
        var metadata = EraCustody.ValidateMetadataObject(Field(c, "metadata"));
        return (shards, metadata);
    }

    private static ReferenceCustodian SandboxCustodian() =>
        new(new ReferenceCustodianOptions { AllowInsecureSandbox = true });

    [Fact]
    public void MatchesPython()
    {
        var v = Section("era_vault");
        var (shards, metadata) = VaultSetup();
        var habitat = Bytes.MustHexToBytes(Str(v, "habitat"));
        var key = EraVault.VaultKeyFromShares(shards, metadata, habitat);
        Assert.Equal(Str(v, "vault_key"), Bytes.BytesToHex(key));

        using var work = new Fixtures.TempDirectory();
        var storePath = work.Join("store");
        Fixtures.CopyDirAll(Fixtures.FixtureDir(Str(v, "dir")), storePath);
        var blob = Bytes.MustHexToBytes(Str(v, "blob"));
        var error = Assert.Throws<EraVaultException>(() =>
            EraVault.OpenWithShares(blob, storePath, shards, metadata, Field(v, "era").IntValue, habitat));
        Assert.Equal(Str(v, "open_after_destroy"), error.Message);
    }

    [Fact]
    public void LifecycleOnFreshStore()
    {
        var v = Section("era_vault");
        var (shards, metadata) = VaultSetup();
        var habitat = Bytes.MustHexToBytes(Str(v, "habitat"));
        using var temp = new Fixtures.TempDirectory();
        var store = temp.Join("store");
        var plaintext = Bytes.Utf8("ts vault secret");
        var blob = EraVault.SealWithShares(plaintext, store, shards, metadata, 3, habitat);
        var opened = EraVault.OpenWithShares(blob, store, shards, metadata, 3, habitat);
        Assert.Equal(plaintext, opened);
        var otherHabitat = new byte[32];
        Array.Fill(otherHabitat, (byte)9);
        Assert.Throws<EraVaultException>(() =>
            EraVault.OpenWithShares(blob, store, shards, metadata, 3, otherHabitat));
        Assert.True(EraVault.DestroyEra(store, shards, metadata, 3, habitat));
        Assert.False(EraVault.DestroyEra(store, shards, metadata, 3, habitat));
        var error = Assert.Throws<EraVaultException>(() =>
            EraVault.OpenWithShares(blob, store, shards, metadata, 3, habitat));
        Assert.Contains("era vault open failed: era has been destroyed", error.Message);
        Assert.Equal(64, EraVault.VaultWindow);
    }

    [Fact]
    public void RefusalsFailClosed()
    {
        var v = Section("era_vault");
        var (shards, metadata) = VaultSetup();
        var habitat = Bytes.MustHexToBytes(Str(v, "habitat"));
        var keyError = Assert.Throws<EraVaultException>(() =>
            EraVault.VaultKeyFromShares(new[] { new byte[8] }, metadata, habitat));
        Assert.Equal("era vault key derivation failed", keyError.Message);

        using var temp = new Fixtures.TempDirectory();
        var notADir = temp.Join("notadir");
        File.WriteAllBytes(notADir, Bytes.Utf8("x"));
        var error = Assert.Throws<EraVaultException>(() =>
            EraVault.OpenWithShares(
                Bytes.MustHexToBytes(Str(v, "blob")),
                notADir,
                shards,
                metadata,
                Field(v, "era").IntValue,
                habitat));
        Assert.Contains("era vault store refused", error.Message);
    }

    [Fact]
    public void OpensCopiedPythonStore()
    {
        var v = Section("era_vault");
        var (shards, metadata) = VaultSetup();
        var habitat = Bytes.MustHexToBytes(Str(v, "habitat"));
        using var temp = new Fixtures.TempDirectory();
        var store = temp.Join("store");
        Fixtures.CopyDirAll(Fixtures.FixtureDir(Str(v, "dir")), store);
        var opened = EraVault.OpenWithShares(
            Bytes.MustHexToBytes(Str(v, "blob_keep")),
            store,
            shards,
            metadata,
            Field(v, "era_keep").IntValue,
            habitat);
        Assert.Equal(Str(v, "plaintext_keep"), Bytes.BytesToHex(opened));
        var error = Assert.Throws<EraVaultException>(() =>
            EraVault.OpenWithShares(
                Bytes.MustHexToBytes(Str(v, "blob")),
                store,
                shards,
                metadata,
                Field(v, "era").IntValue,
                habitat));
        Assert.Contains("era vault open failed: era has been destroyed", error.Message);
    }

    [Fact]
    public void HabitatIsBoundToDestroy()
    {
        using var temp = new Fixtures.TempDirectory();
        var store = temp.Join("store");
        var root = GermlineSoma.CreateSomaRoot();
        var split = EraCustody.SplitRoot(root, 2, 3);
        var shards = split.Shards.Take(2).ToArray();
        var habitatA = Bytes.Utf8("habitat-a");
        var habitatB = Bytes.Utf8("habitat-b");
        var blob = EraVault.SealWithShares(
            Bytes.Utf8("vault secret"),
            store,
            shards,
            split.Metadata,
            1,
            habitatA);
        var error = Assert.Throws<EraVaultException>(() =>
            EraVault.DestroyEra(store, shards, split.Metadata, 1, habitatB));
        Assert.Contains("era vault destroy failed", error.Message);
        Assert.Equal(
            Bytes.Utf8("vault secret"),
            EraVault.OpenWithShares(blob, store, shards, split.Metadata, 1, habitatA));
        Assert.True(EraVault.DestroyEra(store, shards, split.Metadata, 1, habitatA));
        Assert.Throws<EraVaultException>(() =>
            EraVault.OpenWithShares(blob, store, shards, split.Metadata, 1, habitatA));
    }

    [Fact]
    public void TerminalVaultSealOpenDestroyAndRefuse()
    {
        using var temp = new Fixtures.TempDirectory();
        var custody = SandboxCustodian();
        var habitat = Bytes.Utf8("terminal-habitat");
        var vault = new TerminalEraVault(temp.Path, custody, 3);
        Assert.Equal(3, vault.Window);
        var plaintext = Bytes.Utf8("terminal vault secret");
        var blob = vault.Seal(plaintext, 1, habitat);
        var opened = vault.Open(blob, 1, habitat);
        Assert.Equal(plaintext, opened);
        Assert.Equal(new long[] { 1 }, vault.Eras());
        Assert.Equal(EraDestroy.StatusAlive, vault.Status(1));
        var storeId = vault.StoreId();
        Assert.Equal(32, storeId.Length);
        Assert.Equal(storeId, vault.StoreId());
        var raw = File.ReadAllBytes(Path.Combine(temp.Path, "index.json"));
        Assert.False(ContainsSubsequence(raw, plaintext));
        Assert.Throws<EraVaultException>(() => vault.Open(blob, 1, Bytes.Utf8("wrong")));
        var unknown = Assert.Throws<EraVaultException>(() => vault.Open(blob, 2, habitat));
        Assert.Contains("unknown era", unknown.Message);
        Assert.True(vault.Destroy(1));
        Assert.False(vault.Destroy(1));
        Assert.Equal(EraDestroy.StatusDestroyed, vault.Status(1));
        var destroyed = Assert.Throws<EraVaultException>(() => vault.Open(blob, 1, habitat));
        Assert.Contains("destroyed", destroyed.Message);
    }

    [Fact]
    public void TerminalVaultStoreIdWrapsIndexErrors()
    {
        using var temp = new Fixtures.TempDirectory();
        var vault = new TerminalEraVault(temp.Path, SandboxCustodian(), 3);
        File.WriteAllText(Path.Combine(temp.Path, "index.json"), "{not-json");
        var storeError = Assert.Throws<EraVaultException>(() => vault.StoreId());
        Assert.Contains("store index is corrupt", storeError.Message);
        var erasError = Assert.Throws<EraVaultException>(() => vault.Eras());
        Assert.Contains("era vault eras failed", erasError.Message);
        var statusError = Assert.Throws<EraVaultException>(() => vault.Status(1));
        Assert.Contains("era vault status failed", statusError.Message);
    }

    [Fact]
    public void TerminalVaultRestoringBackupCannotReopenDestroyedEra()
    {
        using var temp = new Fixtures.TempDirectory();
        var custody = SandboxCustodian();
        var habitat = Bytes.Utf8("terminal-habitat");
        var vault = new TerminalEraVault(temp.Path, custody, 3);
        var plaintext = Bytes.Utf8("backup protected");
        var blob = vault.Seal(plaintext, 2, habitat);
        var indexPath = Path.Combine(temp.Path, "index.json");
        var indexBackup = File.ReadAllBytes(indexPath);
        Assert.True(vault.Destroy(2));
        File.WriteAllBytes(indexPath, indexBackup);
        var restored = new TerminalEraVault(temp.Path, custody, 3);
        var error = Assert.Throws<EraVaultException>(() => restored.Open(blob, 2, habitat));
        Assert.Contains("destroyed", error.Message);
        Assert.Equal(EraDestroy.StatusDestroyed, restored.Status(2));
    }

    [Fact]
    public void TerminalVaultWrongCustodianDoesNotTombstoneLiveEra()
    {
        using var temp = new Fixtures.TempDirectory();
        var owner = SandboxCustodian();
        var other = SandboxCustodian();
        var habitat = Bytes.Utf8("terminal-habitat");
        var vault = new TerminalEraVault(temp.Path, owner, 3);
        var plaintext = Bytes.Utf8("owned");
        var blob = vault.Seal(plaintext, 3, habitat);
        var wrong = new TerminalEraVault(temp.Path, other, 3);
        Assert.Equal(EraDestroy.StatusUnknown, wrong.Status(3));
        Assert.Empty(wrong.Eras());
        var indexPath = Path.Combine(temp.Path, "index.json");
        var parsed = Canon.Loads(File.ReadAllText(indexPath));
        if (parsed.ContainsKey("destroyed"))
        {
            var destroyed = parsed.ObjectValue["destroyed"];
            Assert.DoesNotContain(
                destroyed.ArrayValue,
                item => item.Kind == CanonKind.Int && item.IntValue == 3);
        }

        Assert.Equal(plaintext, vault.Open(blob, 3, habitat));
        Assert.True(vault.Destroy(3));
    }

    [Fact]
    public void TerminalVaultConstructorRefusesInvalidCustodianOrWindow()
    {
        using var temp = new Fixtures.TempDirectory();
        var noCapError = Assert.Throws<EraVaultException>(() =>
            new TerminalEraVault(temp.Join("a"), new NoCapCustodian(), 3));
        Assert.Contains("store refused", noCapError.Message);
        var windowError = Assert.Throws<EraVaultException>(() =>
            new TerminalEraVault(temp.Join("b"), SandboxCustodian(), 0));
        Assert.Contains("store refused", windowError.Message);
        var vault = new TerminalEraVault(temp.Join("c"), SandboxCustodian());
        Assert.Equal(EraVault.VaultWindow, vault.Window);
        Assert.Equal(64, EraVault.VaultWindow);
    }

    [Fact]
    public void TerminalVaultDestroyFailureLeavesPendingAndRetries()
    {
        var flaky = new FlakyCustodian(failDestroy: true, failEra: null);
        using var temp = new Fixtures.TempDirectory();
        var habitat = Bytes.Utf8("h");
        var vault = new TerminalEraVault(temp.Path, flaky, 3);
        var blob = vault.Seal(Bytes.Utf8("pending guard"), 7, habitat);
        var error = Assert.Throws<EraVaultException>(() => vault.Destroy(7));
        Assert.Contains("destroy failed", error.Message);
        Assert.Equal(EraDestroy.StatusPending, vault.Status(7));
        var pending = Assert.Throws<EraVaultException>(() => vault.Open(blob, 7, habitat));
        Assert.Contains("pending", pending.Message);
        flaky.FailDestroy = false;
        Assert.True(vault.Destroy(7));
        Assert.Equal(EraDestroy.StatusDestroyed, vault.Status(7));
        var destroyed = Assert.Throws<EraVaultException>(() => vault.Open(blob, 7, habitat));
        Assert.Contains("destroyed", destroyed.Message);
    }

    [Fact]
    public void TerminalVaultPruneAndCopiedStore()
    {
        var custody = SandboxCustodian();
        using var temp = new Fixtures.TempDirectory();
        using var copiedTemp = new Fixtures.TempDirectory();
        var vault = new TerminalEraVault(temp.Path, custody, 2);
        foreach (var era in new long[] { 1, 2, 3 })
        {
            vault.Seal(Bytes.Utf8($"era-{era}"), era, Bytes.Utf8("h"));
        }

        Assert.Empty(vault.Prune(3));
        var copied = copiedTemp.Join("copied");
        Fixtures.CopyDirAll(temp.Path, copied);
        var copiedVault = new TerminalEraVault(copied, custody, 2);
        var blob = copiedVault.Seal(Bytes.Utf8("scratch"), 9, Bytes.Utf8("h"));
        Assert.Equal(Bytes.Utf8("scratch"), copiedVault.Open(blob, 9, Bytes.Utf8("h")));
        Assert.Equal(new long[] { 1, 2, 3 }, vault.Prune(10));
    }

    [Fact]
    public void TerminalVaultPruneMapsIncompleteError()
    {
        var flaky = new FlakyCustodian(failDestroy: false, failEra: 1);
        using var temp = new Fixtures.TempDirectory();
        var vault = new TerminalEraVault(temp.Path, flaky, 2);
        foreach (var era in new long[] { 1, 2, 3 })
        {
            vault.Seal(Bytes.Utf8($"era-{era}"), era, Bytes.Utf8("h"));
        }

        var error = Assert.Throws<EraVaultException>(() => vault.Prune(10));
        Assert.Equal(
            "era vault prune failed: prune incomplete: destroyed 2, 3; failed 1 (CustodianError)",
            error.Message);
        Assert.Equal(new long[] { 2, 3 }, error.Destroyed);
        Assert.Equal(EraDestroy.StatusPending, vault.Status(1));
        Assert.Equal(EraDestroy.StatusDestroyed, vault.Status(2));
    }

    [Fact]
    public void TerminalVaultExplicitEpochAndCreate()
    {
        using var temp = new Fixtures.TempDirectory();
        var habitat = Bytes.Utf8("h");
        var vault = new TerminalEraVault(temp.Path, SandboxCustodian(), 3);
        vault.Create(1);
        var createError = Assert.Throws<EraVaultException>(() => vault.Create(1));
        Assert.Contains("era vault create failed", createError.Message);
        Assert.Contains("era already exists", createError.Message);
        var blob = vault.Seal(Bytes.Utf8("secret"), 1, habitat, 2);
        Assert.Equal(Bytes.Utf8("secret"), vault.Open(blob, 1, habitat, 2));
        var openError = Assert.Throws<EraVaultException>(() => vault.Open(blob, 1, habitat));
        Assert.Contains("era vault open failed", openError.Message);
    }

    private static bool ContainsSubsequence(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0)
        {
            return true;
        }

        for (var start = 0; start + needle.Length <= haystack.Length; start++)
        {
            var match = true;
            for (var i = 0; i < needle.Length; i++)
            {
                if (haystack[start + i] != needle[i])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return true;
            }
        }

        return false;
    }

    private sealed class FlakyCustodian : EraDestroyCustodian
    {
        private readonly ReferenceCustodian _inner;

        public FlakyCustodian(bool failDestroy, long? failEra)
        {
            _inner = SandboxCustodian();
            FailDestroy = failDestroy;
            FailEra = failEra;
        }

        public bool FailDestroy { get; set; }

        public long? FailEra { get; }

        public IReadOnlyList<string> Capabilities() => _inner.Capabilities();

        public void Create(byte[] storeId, long era) => _inner.Create(storeId, era);

        public byte[] Seal(byte[] storeId, long era, byte[] plaintext, long epoch, byte[] habitat) =>
            _inner.Seal(storeId, era, plaintext, epoch, habitat);

        public byte[] Open(byte[] storeId, long era, byte[] blob, long epoch, byte[] habitat) =>
            _inner.Open(storeId, era, blob, epoch, habitat);

        public bool Destroy(byte[] storeId, long era)
        {
            if (FailDestroy)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Custodian, "custodian refused");
            }

            if (FailEra == era)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    $"custodian refused era {era}");
            }

            return _inner.Destroy(storeId, era);
        }

        public string Status(byte[] storeId, long era) => _inner.Status(storeId, era);

        public void Close() => _inner.Close();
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
