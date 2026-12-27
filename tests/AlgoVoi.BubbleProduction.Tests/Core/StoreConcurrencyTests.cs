using System.Collections.Concurrent;
using System.Diagnostics;
using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class StoreConcurrencyTests
{
    [Fact]
    public async Task WithStoreLockExcludesConcurrentThreads()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        using var firstDone = new ManualResetEventSlim(false);
        var first = Task.Run(() =>
        {
            Assert.True(EpochStore.WithStoreLock(root, () =>
            {
                entered.Set();
                release.Wait(TimeSpan.FromSeconds(5));
                return true;
            }));
            firstDone.Set();
        });
        Assert.True(entered.Wait(TimeSpan.FromSeconds(5)), "first entrant did not enter");

        using var secondEntered = new ManualResetEventSlim(false);
        using var secondDone = new ManualResetEventSlim(false);
        var second = Task.Run(() =>
        {
            Assert.True(EpochStore.WithStoreLock(root, () =>
            {
                secondEntered.Set();
                return true;
            }));
            secondDone.Set();
        });
        if (secondEntered.Wait(150))
        {
            release.Set();
            await Task.WhenAll(first, second);
            Assert.Fail("WithStoreLock admitted a concurrent thread on the same store root");
        }

        release.Set();
        Assert.True(firstDone.Wait(TimeSpan.FromSeconds(5)), "first thread did not finish");
        Assert.True(secondEntered.Wait(TimeSpan.FromSeconds(5)), "second thread never entered after release");
        Assert.True(secondDone.Wait(TimeSpan.FromSeconds(5)), "second thread did not finish");
        await Task.WhenAll(first, second);
    }

    [Fact]
    public async Task EpochStoreConcurrentSeparateObjects()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        var vault = Enumerable.Repeat((byte)7, 32).ToArray();
        const int workers = 8;
        const int perWorker = 10;
        var errors = new ConcurrentBag<string>();
        var tasks = Enumerable.Range(0, workers).Select(worker => Task.Run(() =>
        {
            EpochStore store;
            try
            {
                store = new EpochStore(root, 64);
            }
            catch (Exception error)
            {
                errors.Add($"open: {error.Message}");
                return;
            }

            for (var iteration = 0; iteration < perWorker; iteration++)
            {
                var era = 1L + worker * perWorker + iteration;
                var key = Enumerable.Repeat((byte)era, 32).ToArray();
                try
                {
                    store.Put(era, key, vault);
                }
                catch (Exception error)
                {
                    errors.Add($"put {era}: {error.Message}");
                }

                try
                {
                    var got = store.Get(era, vault, null);
                    if (!got.SequenceEqual(key))
                    {
                        errors.Add($"get {era} returned wrong key");
                    }
                }
                catch (Exception error)
                {
                    errors.Add($"get {era}: {error.Message}");
                }

                try
                {
                    _ = store.Eras();
                }
                catch (Exception error)
                {
                    errors.Add($"eras {era}: {error.Message}");
                }
            }
        })).ToArray();
        await Task.WhenAll(tasks);
        Assert.True(errors.IsEmpty, $"concurrent errors: {string.Join("; ", errors)}");
        var finalStore = new EpochStore(root, 64);
        Assert.Equal(workers * perWorker, finalStore.Eras().Length);
    }

    [Fact]
    public void WithStoreLockReclaimsStaleLocksWithOwnershipChecks()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        var lockPath = Path.Combine(root, EpochStore.EpochLockName);

        File.WriteAllText(lockPath, $"{Environment.ProcessId} 1 stale\n");
        var called = 0;
        Assert.True(EpochStore.WithStoreLock(root, () =>
        {
            called++;
            return true;
        }));
        Assert.Equal(1, called);
        Assert.False(File.Exists(lockPath));

        File.WriteAllText(lockPath, "not-a-pid\n");
        Assert.True(EpochStore.WithStoreLock(root, () => true));
        Assert.False(File.Exists(lockPath));

        File.WriteAllText(lockPath, $"{Environment.ProcessId} 1 stale\n");
        var reclaimPath = Path.Combine(root, EpochStore.EpochLockName + ".reclaim");
        File.WriteAllText(reclaimPath, $"{Environment.ProcessId} 1 stale\n");
        Assert.True(EpochStore.WithStoreLock(root, () => true));
        Assert.False(File.Exists(lockPath));
        Assert.False(File.Exists(reclaimPath));

        var startInfo = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd", "/C exit 0")
            : new ProcessStartInfo("sh", "-c \"exit 0\"");
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        using var child = Process.Start(startInfo);
        Assert.NotNull(child);
        var deadPid = child!.Id;
        child.WaitForExit();
        File.WriteAllText(lockPath, $"{deadPid} 1 dead\n");
        Assert.True(EpochStore.WithStoreLock(root, () =>
        {
            called++;
            return true;
        }));
        Assert.Equal(2, called);
        Assert.False(File.Exists(lockPath));

        Assert.True(EpochStore.WithStoreLock(root, () =>
        {
            File.WriteAllText(lockPath, "999999 1 foreign\n");
            return true;
        }));
        Assert.Equal("999999 1 foreign\n", File.ReadAllText(lockPath));
    }
}
