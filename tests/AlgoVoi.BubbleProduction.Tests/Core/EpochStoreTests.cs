using System.Security.Cryptography;
using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class EpochStoreTests
{
    [Fact]
    public void FixtureAndLifecycle()
    {
        var fixture = Fixtures.Root.GetProperty("epoch_store");
        var vaultKey = Fixtures.HexBytes(fixture, "vault_key");
        var window = fixture.GetProperty("window").GetInt64();
        using var temp = new Fixtures.TempDirectory();
        var fixtureCopy = temp.Join("epoch_store_fixture");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("epoch_store_fixture"), fixtureCopy);
        var store = new EpochStore(fixtureCopy, window);
        var wantEras = fixture.GetProperty("eras").EnumerateArray().Select(item => item.GetInt64()).ToArray();
        Assert.Equal(wantEras, store.Eras());
        var keys = fixture.GetProperty("keys");
        var k2 = store.Get(2, vaultKey, null);
        Assert.Equal(keys.GetProperty("2").GetString()!, Bytes.BytesToHex(k2));
        var k4 = store.Get(4, vaultKey, 6L);
        Assert.Equal(keys.GetProperty("4").GetString()!, Bytes.BytesToHex(k4));
        var destroyedError = Assert.Throws<EpochStoreException>(() => store.Get(1, vaultKey, null));
        Assert.Contains("destroyed", destroyedError.Message);
        Assert.Throws<EpochStoreException>(() => store.Get(2, Enumerable.Repeat((byte)0xff, 32).ToArray(), null));
        var windowError = Assert.Throws<EpochStoreException>(() => store.Get(4, vaultKey, 8L));
        Assert.Contains("outside retained window", windowError.Message);

        var root = temp.Join("fresh");
        var fresh = new EpochStore(root, 3);
        var key = Enumerable.Repeat((byte)7, 32).ToArray();
        fresh.Put(5, key, vaultKey);
        Assert.Equal(key, fresh.Get(5, vaultKey, null));
        var duplicate = Assert.Throws<EpochStoreException>(() => fresh.Put(5, key, vaultKey));
        Assert.Contains("already stored", duplicate.Message);
        Assert.Throws<EpochStoreException>(() => fresh.Put(0, key, vaultKey));
        Assert.Throws<EpochStoreException>(() => fresh.Put(5, new byte[31], vaultKey));
        for (var era = 1L; era <= 6; era++)
        {
            if (era != 5)
            {
                fresh.Put(era, Enumerable.Repeat((byte)era, 32).ToArray(), vaultKey);
            }
        }

        var pruned = fresh.Prune(5, vaultKey);
        Assert.Equal(new long[] { 1 }, pruned);
        Assert.False(File.Exists(Path.Combine(root, "000000000001")));
        var resurrect = Assert.Throws<EpochStoreException>(() => fresh.Put(1, key, vaultKey));
        Assert.Contains("resurrect", resurrect.Message);
        Assert.True(fresh.Destroy(2, vaultKey));
        Assert.False(fresh.Destroy(2, vaultKey));
        Assert.Throws<EpochStoreException>(() => fresh.Prune(7, Enumerable.Repeat((byte)0xab, 32).ToArray()));
        Assert.Equal(key, fresh.Get(5, vaultKey, null));
        var reopened = new EpochStore(root, 3);
        Assert.Equal(new long[] { 3, 4, 5, 6 }, reopened.Eras());
    }

    [Fact]
    public void RefusalsAndCorruptIndex()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        Assert.Equal(
            "root must be a non-empty path",
            Assert.Throws<EpochStoreException>(() => new EpochStore(string.Empty, 1)).Message);
        Assert.Equal(
            "window must be >= 1",
            Assert.Throws<EpochStoreException>(() => new EpochStore(root, 0)).Message);
        var filePath = temp.Join("notadir");
        File.WriteAllText(filePath, "x");
        Assert.Equal(
            "cannot create store root",
            Assert.Throws<EpochStoreException>(() => new EpochStore(filePath, 1)).Message);

        var store = new EpochStore(root, 3);
        var vault = Enumerable.Repeat((byte)9, 32).ToArray();
        var key = Enumerable.Repeat((byte)1, 32).ToArray();
        Assert.Equal(
            "era must be a positive integer",
            Assert.Throws<EpochStoreException>(() => store.Put(0, key, vault)).Message);
        Assert.Equal(
            "era must be a positive integer",
            Assert.Throws<EpochStoreException>(() => store.Get(-1, key, null)).Message);
        Assert.Equal(
            "era must be a positive integer",
            Assert.Throws<EpochStoreException>(() => store.Destroy(0, vault)).Message);
        Assert.Equal(
            "vault_key must be exactly 32 bytes",
            Assert.Throws<EpochStoreException>(() => store.Put(1, key, new byte[31])).Message);
        Assert.Equal(
            "key must be exactly 32 bytes",
            Assert.Throws<EpochStoreException>(() => store.Put(1, new byte[31], vault)).Message);
        Assert.Equal(
            "invalid current value",
            Assert.Throws<EpochStoreException>(() => store.Get(1, vault, -1L)).Message);
        Assert.Equal(
            "invalid current value",
            Assert.Throws<EpochStoreException>(() => store.Prune(-1, vault)).Message);
        Assert.Equal(
            "unknown era",
            Assert.Throws<EpochStoreException>(() => store.Get(5, vault, null)).Message);
        store.Put(3, key, vault);
        Assert.Equal(
            "era is in the future",
            Assert.Throws<EpochStoreException>(() => store.Get(3, vault, 2L)).Message);
        Assert.Empty(store.Prune(3, vault));

        var indexPath = Path.Combine(root, "index.json");
        File.WriteAllText(indexPath, "{\"destroyed\":[],\"pending\":[3],\"pending_proofs\":{\"3\":\"deadbeef\"}}");
        Assert.Equal(
            "era destruction is pending",
            Assert.Throws<EpochStoreException>(() => store.Get(3, vault, null)).Message);
        Assert.Equal(
            "cannot resurrect a destroyed or pending-destroy era",
            Assert.Throws<EpochStoreException>(() => store.Put(3, key, vault)).Message);
        Assert.Equal(
            "invalid pending completion proof",
            Assert.Throws<EpochStoreException>(() => store.Prune(10, vault)).Message);
        File.WriteAllText(indexPath, "{\"destroyed\":[],\"pending\":[3],\"pending_proofs\":{}}");
        Assert.Equal(
            "pending era has no completion proof",
            Assert.Throws<EpochStoreException>(() => store.Prune(10, vault)).Message);

        File.WriteAllText(indexPath, "{not json");
        Assert.Equal("Failed to load index", Assert.Throws<EpochStoreException>(() => store.Eras()).Message);
        File.WriteAllText(indexPath, "{\"destroyed\":\"bad\"}");
        Assert.Equal("Failed to load index", Assert.Throws<EpochStoreException>(() => store.Eras()).Message);
        File.WriteAllText(indexPath, "{\"pending\":[true]}");
        Assert.Throws<EpochStoreException>(() => store.Eras());
        File.WriteAllText(indexPath, "{not json");
        Assert.Equal(
            "Failed to load index",
            Assert.Throws<EpochStoreException>(() => new EpochStore(root, 3)).Message);
    }

    [Fact]
    public void SymlinkRootRefused()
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

        var error = Assert.Throws<EpochStoreException>(() => new EpochStore(link, 3));
        Assert.Equal("store root must not be a symlink", error.Message);
    }

    [Fact]
    public void WithStoreLockReleasesCleanlyAndPreservesForeignLock()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        Assert.True(EpochStore.WithStoreLock(root, () => true));
        var lockPath = Path.Combine(root, EpochStore.EpochLockName);
        Assert.False(File.Exists(lockPath));

        Assert.True(EpochStore.WithStoreLock(root, () =>
        {
            File.WriteAllText(lockPath, "999999 1 foreign\n");
            return true;
        }));
        Assert.Equal("999999 1 foreign\n", File.ReadAllText(lockPath));
    }

    [Fact]
    public void PendingProofAllowsCompletionWithVaultKey()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        var store = new EpochStore(root, 3);
        var vault = Enumerable.Repeat((byte)9, 32).ToArray();
        store.Put(4, Enumerable.Repeat((byte)4, 32).ToArray(), vault);
        var message = Bytes.ConcatBytes(
            Bytes.Utf8("epoch-store-pending-v1:"),
            Bytes.UInt64BE(4));
        var proof = Bytes.BytesToHex(HMACSHA256.HashData(vault, message));
        var indexPath = Path.Combine(root, "index.json");
        File.WriteAllText(
            indexPath,
            $"{{\"destroyed\":[],\"pending\":[4],\"pending_proofs\":{{\"4\":\"{proof}\"}}}}");
        var destroyed = store.Prune(8, vault);
        Assert.Equal(new long[] { 4 }, destroyed);
        Assert.False(File.Exists(Path.Combine(root, "000000000004")));
        Assert.Equal("era has been destroyed", Assert.Throws<EpochStoreException>(() => store.Get(4, vault, null)).Message);
    }

    [Fact]
    public void SymlinkEraPathRefusedDuringPruneWithoutOverwritingTarget()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = new EpochStore(root, 3);
        var vault = Enumerable.Repeat((byte)9, 32).ToArray();
        store.Put(2, Enumerable.Repeat((byte)2, 32).ToArray(), vault);
        var eraPath = Path.Combine(root, "000000000002");
        var ciphertext = File.ReadAllBytes(eraPath);
        var target = temp.Join("outside.bin");
        File.WriteAllBytes(target, ciphertext);
        File.Delete(eraPath);
        try
        {
            File.CreateSymbolicLink(eraPath, target);
        }
        catch (Exception)
        {
            return;
        }

        Assert.Throws<EpochStoreException>(() => store.Prune(10, vault));
        Assert.Equal(ciphertext, File.ReadAllBytes(target));
        Assert.True((File.GetAttributes(eraPath) & FileAttributes.ReparsePoint) != 0);
    }

    [Fact]
    public void CorruptEraFileAbortsPruneWithoutDeletingAnything()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var store = new EpochStore(root, 3);
        var vault = Enumerable.Repeat((byte)9, 32).ToArray();
        foreach (var era in new long[] { 1, 2, 3 })
        {
            store.Put(era, Enumerable.Repeat((byte)era, 32).ToArray(), vault);
        }

        File.WriteAllText(Path.Combine(root, "000000000002"), "corrupt");
        Assert.Equal(
            "corrupt era file",
            Assert.Throws<EpochStoreException>(() => store.Prune(10, vault)).Message);
        Assert.Equal(new long[] { 1, 2, 3 }, store.Eras());
        foreach (var era in new long[] { 1, 2, 3 })
        {
            Assert.True(File.Exists(Path.Combine(root, $"{era:D12}")));
        }
    }

    [Fact]
    public void StaleHandleCannotResurrectOrReadDestroyedEra()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var stale = new EpochStore(root, 1);
        var pruner = new EpochStore(root, 1);
        var vault = Enumerable.Repeat((byte)9, 32).ToArray();
        var key = Enumerable.Repeat((byte)5, 32).ToArray();
        stale.Put(5, key, vault);
        Assert.Equal(new long[] { 5 }, pruner.Prune(10, vault));
        Assert.Throws<EpochStoreException>(() => stale.Put(5, key, vault));
        Assert.Throws<EpochStoreException>(() => stale.Get(5, vault, null));
        Assert.False(File.Exists(Path.Combine(root, "000000000005")));
    }

    [Fact]
    public void StaleHandleRefusesDestroyedEraEvenIfCiphertextReturns()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Join("store");
        var staleEras = new EpochStore(root, 1);
        var staleGet = new EpochStore(root, 1);
        var pruner = new EpochStore(root, 1);
        var vault = Enumerable.Repeat((byte)9, 32).ToArray();
        staleEras.Put(5, Enumerable.Repeat((byte)5, 32).ToArray(), vault);
        var eraPath = Path.Combine(root, "000000000005");
        var ciphertext = File.ReadAllBytes(eraPath);
        Assert.Equal(new long[] { 5 }, pruner.Prune(10, vault));
        File.WriteAllBytes(eraPath, ciphertext);
        Assert.Empty(staleEras.Eras());
        Assert.Equal(
            "era has been destroyed",
            Assert.Throws<EpochStoreException>(() => staleGet.Get(5, vault, null)).Message);
    }

    [Fact]
    public void OpenRegularFileChecksShape()
    {
        using var temp = new Fixtures.TempDirectory();
        var path = temp.Join("era.bin");
        File.WriteAllBytes(path, [1, 2, 3]);
        using (var stream = EpochStore.OpenRegularFile(path))
        {
            Assert.Equal(3, stream.Length);
        }

        var missing = Assert.Throws<OpenRegularFileException>(() => EpochStore.OpenRegularFile(temp.Join("missing")));
        Assert.True(missing.IsNotFound);
        Assert.Equal("not found", missing.Message);
        var directory = Assert.Throws<OpenRegularFileException>(() => EpochStore.OpenRegularFile(temp.Path));
        Assert.False(directory.IsNotFound);
        Assert.Equal("era path must be a regular file", directory.Message);

        var link = temp.Join("link.bin");
        try
        {
            File.CreateSymbolicLink(link, path);
        }
        catch (Exception)
        {
            return;
        }

        var symlink = Assert.Throws<OpenRegularFileException>(() => EpochStore.OpenRegularFile(link));
        Assert.Equal("era path must be a regular file", symlink.Message);
    }
}
