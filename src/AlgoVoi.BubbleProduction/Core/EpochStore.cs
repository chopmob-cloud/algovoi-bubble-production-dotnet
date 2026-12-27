using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when an epoch-store operation is refused.</summary>
public sealed class EpochStoreException : Exception
{
    public EpochStoreException(string message) : base(message)
    {
    }
}

/// <summary>Raised when <see cref="EpochStore.OpenRegularFile"/> refuses a path.</summary>
public sealed class OpenRegularFileException : Exception
{
    public OpenRegularFileException(bool isNotFound, string message) : base(message)
    {
        IsNotFound = isNotFound;
    }

    /// <summary>True when the path does not exist.</summary>
    public bool IsNotFound { get; }
}

/// <summary>
/// Encrypted at-rest era key store ported from bubble <c>core/epoch_store</c>.
/// Per-era keys are AES-256-GCM encrypted with the era as AAD. Destruction is
/// tombstoned with a two-phase pending index, and <see cref="WithStoreLock{T}"/>
/// serialises cooperating threads and processes over a store root.
/// </summary>
public sealed class EpochStore
{
    /// <summary>Lock file name inside a store root.</summary>
    public const string EpochLockName = ".epoch-store.lock";

    /// <summary>Index file name inside a store root.</summary>
    public const string EpochIndexName = "index.json";

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> StoreLocks = new();

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly string _indexPath;
    private readonly SortedSet<long> _destroyed = [];
    private readonly SortedSet<long> _pending = [];
    private readonly SortedDictionary<long, string> _pendingProofs = [];

    /// <summary>Creates or opens a store.</summary>
    public EpochStore(string root, long window)
    {
        if (string.IsNullOrEmpty(root))
        {
            throw new EpochStoreException("root must be a non-empty path");
        }

        if (window < 1)
        {
            throw new EpochStoreException("window must be >= 1");
        }

        if (IsSymlink(root))
        {
            throw new EpochStoreException("store root must not be a symlink");
        }

        try
        {
            Directory.CreateDirectory(root);
        }
        catch (Exception)
        {
            throw new EpochStoreException("cannot create store root");
        }

        if (IsSymlink(root))
        {
            throw new EpochStoreException("store root must not be a symlink");
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(
                    root,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            catch (Exception)
            {
                // Best effort, matching the reference's ignored chmod error.
            }
        }

        Root = root;
        Window = window;
        _indexPath = Path.Combine(root, EpochIndexName);
        LoadIndex();
    }

    /// <summary>Store root directory.</summary>
    public string Root { get; }

    /// <summary>Retained window in eras.</summary>
    public long Window { get; }

    internal static string LockKey(string root)
    {
        string absolute;
        try
        {
            absolute = Path.GetFullPath(root);
        }
        catch (Exception)
        {
            absolute = root;
        }

        return OperatingSystem.IsWindows() ? absolute.ToLowerInvariant() : absolute;
    }

    private static SemaphoreSlim StoreLockFor(string key) =>
        StoreLocks.GetOrAdd(key, _ => new SemaphoreSlim(1, 1));

    private static string StoreLockPayload()
    {
        string token;
        try
        {
            token = Bytes.BytesToHex(Bytes.RandomBytes(8));
        }
        catch (Exception)
        {
            token = "0";
        }

        var nanos = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1_000_000L;
        return $"{Environment.ProcessId} {nanos} {token}\n";
    }

    private static bool StoreLockStale(string raw, DateTime mtimeUtc)
    {
        var text = raw.Trim();
        if (text.Length == 0)
        {
            var elapsed = DateTime.UtcNow - mtimeUtc;
            return elapsed > TimeSpan.FromSeconds(5);
        }

        var parts = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return true;
        }

        if (!long.TryParse(parts[0], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var pid))
        {
            return true;
        }

        if (pid <= 0 || pid == Environment.ProcessId)
        {
            return true;
        }

        return !ProcessAlive(pid);
    }

    private static bool ProcessAlive(long pid)
    {
        if (pid <= 0 || pid > int.MaxValue)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById((int)pid);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }

    private static bool StoreRemoveIfMatches(string path, string expected)
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(path);
        }
        catch (Exception)
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expected);
        if (!raw.AsSpan().SequenceEqual(expectedBytes))
        {
            return false;
        }

        try
        {
            File.Delete(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return true;
        }
        catch (DirectoryNotFoundException)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool IsAlreadyExists(string path, IOException error) =>
        File.Exists(path) ||
        error.HResult == unchecked((int)0x80070050) ||
        error.HResult == unchecked((int)0x800700B7) ||
        error.HResult == 17;

    private static bool TryOpenNewExclusive(string path, out FileStream? stream)
    {
        try
        {
            stream = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch (IOException error) when (IsAlreadyExists(path, error))
        {
            stream = null;
            return false;
        }
        catch (UnauthorizedAccessException error) when (File.Exists(path))
        {
            _ = error;
            stream = null;
            return false;
        }
    }

    private static void WriteAndFlush(FileStream stream, byte[] payload)
    {
        stream.Write(payload);
        stream.Flush(flushToDisk: true);
    }

    private static bool StoreTryPublishExclusive(string target, string payload)
    {
        byte[] rnd;
        try
        {
            rnd = Bytes.RandomBytes(8);
        }
        catch (Exception)
        {
            return false;
        }

        var tempPath = $"{target}.{Bytes.BytesToHex(rnd)}.tmp";
        FileStream stream;
        try
        {
            stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        }
        catch (Exception)
        {
            return false;
        }

        try
        {
            var bytes = Encoding.UTF8.GetBytes(payload);
            WriteAndFlush(stream, bytes);
        }
        catch (Exception)
        {
            stream.Dispose();
            TryDelete(tempPath);
            return false;
        }

        stream.Dispose();
        var published = false;
        try
        {
            File.Move(tempPath, target, overwrite: false);
            published = true;
        }
        catch (Exception)
        {
            published = false;
        }

        if (!published)
        {
            TryDelete(tempPath);
        }

        return published;
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception)
        {
            // Best effort.
        }
    }

    private static bool IsSymlink(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool PathExistsAny(string path)
    {
        try
        {
            _ = File.GetAttributes(path);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private sealed class StoreLockGuard : IDisposable
    {
        private readonly string _lockPath;
        private readonly string _payload;
        private readonly SemaphoreSlim _rootLock;
        private bool _disposed;

        public StoreLockGuard(string lockPath, string payload, SemaphoreSlim rootLock)
        {
            _lockPath = lockPath;
            _payload = payload;
            _rootLock = rootLock;
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                _ = StoreRemoveIfMatches(_lockPath, _payload);
            }
            finally
            {
                _rootLock.Release();
            }
        }
    }

    private static StoreLockGuard AcquireStoreLock(string root)
    {
        var key = LockKey(root);
        var semaphore = StoreLockFor(key);
        semaphore.Wait();
        var acquired = false;
        try
        {
            if (IsSymlink(root))
            {
                throw new EpochStoreException("store root must not be a symlink");
            }

            var lockPath = Path.Combine(root, EpochLockName);
            var deadline = DateTime.UtcNow.AddSeconds(60);
            var payload = StoreLockPayload();
            while (true)
            {
                FileStream? stream;
                bool created;
                try
                {
                    created = TryOpenNewExclusive(lockPath, out stream);
                }
                catch (Exception)
                {
                    throw new EpochStoreException("cannot open store lock");
                }

                if (created)
                {
                    try
                    {
                        WriteAndFlush(stream!, Encoding.UTF8.GetBytes(payload));
                    }
                    catch (Exception)
                    {
                        stream?.Dispose();
                        TryDelete(lockPath);
                        throw new EpochStoreException("cannot open store lock");
                    }
                    finally
                    {
                        stream?.Dispose();
                    }

                    acquired = true;
                    return new StoreLockGuard(lockPath, payload, semaphore);
                }

                byte[]? rawLock = null;
                try
                {
                    rawLock = File.ReadAllBytes(lockPath);
                }
                catch (Exception)
                {
                    // The lock disappeared between attempts; loop and retry.
                }

                if (rawLock is not null)
                {
                    var content = Encoding.UTF8.GetString(rawLock);
                    var mtime = DateTime.MinValue;
                    try
                    {
                        var info = new FileInfo(lockPath);
                        if (info.Exists)
                        {
                            mtime = info.LastWriteTimeUtc;
                        }
                    }
                    catch (Exception)
                    {
                        mtime = DateTime.MinValue;
                    }

                    if (StoreLockStale(content, mtime))
                    {
                        var reclaimPath = lockPath + ".reclaim";
                        var claim = StoreLockPayload();
                        if (StoreTryPublishExclusive(reclaimPath, claim))
                        {
                            try
                            {
                                var current = File.ReadAllBytes(lockPath);
                                if (current.AsSpan().SequenceEqual(rawLock))
                                {
                                    _ = StoreRemoveIfMatches(lockPath, content);
                                }
                            }
                            catch (Exception)
                            {
                                // Best effort compare-before-remove.
                            }

                            _ = StoreRemoveIfMatches(reclaimPath, claim);
                            continue;
                        }

                        try
                        {
                            var rawReclaim = File.ReadAllBytes(reclaimPath);
                            var reclaimContent = Encoding.UTF8.GetString(rawReclaim);
                            var reclaimInfo = new FileInfo(reclaimPath);
                            var reclaimMtime = reclaimInfo.Exists ? reclaimInfo.LastWriteTimeUtc : DateTime.MinValue;
                            if (StoreLockStale(reclaimContent, reclaimMtime))
                            {
                                _ = StoreRemoveIfMatches(reclaimPath, reclaimContent);
                            }
                        }
                        catch (Exception)
                        {
                            // Ignore reclaim marker cleanup failures.
                        }
                    }
                }

                if (DateTime.UtcNow > deadline)
                {
                    throw new EpochStoreException("cannot lock store");
                }

                Thread.Sleep(25);
            }
        }
        finally
        {
            if (!acquired)
            {
                semaphore.Release();
            }
        }
    }

    /// <summary>
    /// Serialises access to a store root across threads and cooperating
    /// processes. The lock is not reentrant.
    /// </summary>
    public static T WithStoreLock<T>(string root, Func<T> callback)
    {
        ArgumentNullException.ThrowIfNull(callback);
        using var guard = AcquireStoreLock(root);
        return callback();
    }

    private static void CheckVaultKey(byte[]? vaultKey)
    {
        if (vaultKey is null || vaultKey.Length != 32)
        {
            throw new EpochStoreException("vault_key must be exactly 32 bytes");
        }
    }

    private static string PendingProof(byte[] vaultKey, long era)
    {
        var message = Bytes.ConcatBytes(
            Bytes.Utf8("epoch-store-pending-v1:"),
            Bytes.UInt64BE((ulong)era));
        return Bytes.BytesToHex(HMACSHA256.HashData(vaultKey, message));
    }

    private static bool ConstantTimeStringEqual(string a, string b) =>
        Bytes.ConstantTimeEqual(Bytes.Utf8(a), Bytes.Utf8(b));

    private static bool TryUintFromValue(CanonValue value, out long era)
    {
        switch (value.Kind)
        {
            case CanonKind.Int:
                if (value.IntValue >= 0)
                {
                    era = value.IntValue;
                    return true;
                }

                break;
            case CanonKind.BigInt:
                if (value.BigIntValue >= 0 && value.BigIntValue <= long.MaxValue)
                {
                    era = (long)value.BigIntValue;
                    return true;
                }

                break;
            case CanonKind.Float:
                var number = value.FloatValue;
                if (double.IsFinite(number) &&
                    number >= 0.0 &&
                    Math.Truncate(number) == number &&
                    number <= long.MaxValue)
                {
                    era = (long)number;
                    return true;
                }

                break;
        }

        era = 0;
        return false;
    }

    private sealed class IndexState
    {
        public SortedSet<long> Destroyed { get; } = [];
        public SortedSet<long> Pending { get; } = [];
        public SortedDictionary<long, string> PendingProofs { get; } = [];
    }

    private static IndexState ReadIndexFile(string indexPath)
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(indexPath);
        }
        catch (FileNotFoundException)
        {
            return new IndexState();
        }
        catch (DirectoryNotFoundException)
        {
            return new IndexState();
        }
        catch (Exception)
        {
            throw new EpochStoreException("Failed to load index");
        }

        string text;
        try
        {
            text = StrictUtf8.GetString(raw);
        }
        catch (Exception)
        {
            throw new EpochStoreException("Failed to load index");
        }

        CanonValue data;
        try
        {
            data = Canon.Loads(text);
        }
        catch (CanonException)
        {
            throw new EpochStoreException("Failed to load index");
        }

        var state = new IndexState();
        if (data.ObjectValue.TryGetValue("destroyed", out var destroyedValue))
        {
            switch (destroyedValue.Kind)
            {
                case CanonKind.Null:
                    break;
                case CanonKind.Array:
                    foreach (var item in destroyedValue.ArrayValue)
                    {
                        if (!TryUintFromValue(item, out var era))
                        {
                            throw new EpochStoreException("Failed to load index");
                        }

                        state.Destroyed.Add(era);
                    }

                    break;
                default:
                    throw new EpochStoreException("Failed to load index");
            }
        }

        if (data.ObjectValue.TryGetValue("pending", out var pendingValue))
        {
            switch (pendingValue.Kind)
            {
                case CanonKind.Null:
                    break;
                case CanonKind.Array:
                    foreach (var item in pendingValue.ArrayValue)
                    {
                        if (!TryUintFromValue(item, out var era))
                        {
                            throw new EpochStoreException("Failed to load index");
                        }

                        state.Pending.Add(era);
                    }

                    break;
                default:
                    throw new EpochStoreException("Failed to load index");
            }
        }

        if (data.ObjectValue.TryGetValue("pending_proofs", out var proofsValue))
        {
            switch (proofsValue.Kind)
            {
                case CanonKind.Null:
                    break;
                case CanonKind.Object:
                    foreach (var pair in proofsValue.ObjectValue)
                    {
                        if (pair.Value.Kind != CanonKind.String)
                        {
                            continue;
                        }

                        if (pair.Key.Length == 0 || !pair.Key.All(c => c >= '0' && c <= '9'))
                        {
                            throw new EpochStoreException("Failed to load index");
                        }

                        if (!long.TryParse(pair.Key, NumberStyles.None, CultureInfo.InvariantCulture, out var era))
                        {
                            throw new EpochStoreException("Failed to load index");
                        }

                        if (state.Pending.Contains(era))
                        {
                            state.PendingProofs[era] = pair.Value.StringValue;
                        }
                    }

                    break;
                default:
                    throw new EpochStoreException("Failed to load index");
            }
        }

        return state;
    }

    /// <summary>Writes <paramref name="data"/> atomically via an exclusive temporary file and rename.</summary>
    internal static void AtomicWrite(string filePath, byte[] data)
    {
        var root = Path.GetDirectoryName(filePath);
        if (string.IsNullOrEmpty(root))
        {
            root = ".";
        }

        string? tmpPath = null;
        FileStream? handle = null;
        for (var attempt = 0; attempt < 128; attempt++)
        {
            var rnd = Bytes.RandomBytes(8);
            var candidate = Path.Combine(root, $".tmp-{Bytes.BytesToHex(rnd)}");
            try
            {
                handle = new FileStream(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                tmpPath = candidate;
                break;
            }
            catch (IOException error) when (IsAlreadyExists(candidate, error))
            {
                continue;
            }
        }

        if (tmpPath is null || handle is null)
        {
            throw new IOException("cannot create temporary file");
        }

        try
        {
            WriteAndFlush(handle, data);
            handle.Dispose();
            handle = null;
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch (Exception)
                {
                    // Best effort, matching the reference.
                }
            }

            File.Move(tmpPath, filePath, overwrite: true);
        }
        catch (Exception)
        {
            handle?.Dispose();
            TryDelete(tmpPath);
            throw;
        }
    }

    /// <summary>Opens a regular file without following symlinks.</summary>
    public static FileStream OpenRegularFile(string filePath)
    {
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(filePath);
        }
        catch (FileNotFoundException)
        {
            throw new OpenRegularFileException(true, "not found");
        }
        catch (DirectoryNotFoundException)
        {
            throw new OpenRegularFileException(true, "not found");
        }
        catch (Exception)
        {
            throw new OpenRegularFileException(false, "cannot stat era file");
        }

        if ((attributes & FileAttributes.Directory) != 0 ||
            (attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new OpenRegularFileException(false, "era path must be a regular file");
        }

        FileStream stream;
        try
        {
            stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.ReadWrite | FileShare.Delete);
        }
        catch (FileNotFoundException)
        {
            throw new OpenRegularFileException(true, "not found");
        }
        catch (DirectoryNotFoundException)
        {
            throw new OpenRegularFileException(true, "not found");
        }
        catch (Exception)
        {
            throw new OpenRegularFileException(false, "cannot open era file");
        }

        try
        {
            var after = File.GetAttributes(filePath);
            if ((after & FileAttributes.Directory) != 0 ||
                (after & FileAttributes.ReparsePoint) != 0)
            {
                stream.Dispose();
                throw new OpenRegularFileException(false, "era path must be a regular file");
            }
        }
        catch (OpenRegularFileException)
        {
            throw;
        }
        catch (Exception)
        {
            stream.Dispose();
            throw new OpenRegularFileException(false, "era path changed while opening");
        }

        return stream;
    }

    private static string EraFilePath(string root, long era) =>
        Path.Combine(root, era.ToString("D12", CultureInfo.InvariantCulture));

    private static long EnsureValidEra(long era)
    {
        if (era <= 0)
        {
            throw new EpochStoreException("era must be a positive integer");
        }

        return era;
    }

    private void LoadIndex()
    {
        var state = ReadIndexFile(_indexPath);
        _destroyed.Clear();
        _destroyed.UnionWith(state.Destroyed);
        _pending.Clear();
        _pending.UnionWith(state.Pending);
        _pendingProofs.Clear();
        foreach (var pair in state.PendingProofs)
        {
            _pendingProofs[pair.Key] = pair.Value;
        }
    }

    private void SaveIndex()
    {
        var destroyed = string.Join(",", _destroyed.Select(era => era.ToString(CultureInfo.InvariantCulture)));
        var pendingList = _pending.ToList();
        var pending = string.Join(",", pendingList.Select(era => era.ToString(CultureInfo.InvariantCulture)));
        var proofs = new List<string>();
        foreach (var era in pendingList)
        {
            if (_pendingProofs.TryGetValue(era, out var proof))
            {
                proofs.Add($"\"{era.ToString(CultureInfo.InvariantCulture)}\":\"{proof}\"");
            }
        }

        var payload = $"{{\"destroyed\":[{destroyed}],\"pending\":[{pending}],\"pending_proofs\":{{{string.Join(",", proofs)}}}}}";
        try
        {
            AtomicWrite(_indexPath, Bytes.Utf8(payload));
        }
        catch (Exception)
        {
            throw new EpochStoreException("Failed to save index");
        }
    }

    private T RunLocked<T>(Func<T> callback) => WithStoreLock(Root, () =>
    {
        LoadIndex();
        return callback();
    });

    /// <summary>Returns stored eras excluding destroyed and pending ones.</summary>
    public long[] Eras()
    {
        var eras = RunLocked(() => ErasLocked());
        Array.Sort(eras);
        return eras;
    }

    private long[] ErasLocked()
    {
        string[] entries;
        try
        {
            entries = Directory.GetFileSystemEntries(Root);
        }
        catch (Exception)
        {
            throw new EpochStoreException("cannot read store root");
        }

        var output = new List<long>();
        foreach (var entry in entries)
        {
            var name = Path.GetFileName(entry);
            if (name == EpochIndexName)
            {
                continue;
            }

            if (name.Length < 12 || name.Length > 20 || !name.All(c => c >= '0' && c <= '9'))
            {
                continue;
            }

            if (!long.TryParse(name, NumberStyles.None, CultureInfo.InvariantCulture, out var era))
            {
                continue;
            }

            if (era <= 0 || name != era.ToString("D12", CultureInfo.InvariantCulture))
            {
                continue;
            }

            if (!_destroyed.Contains(era) && !_pending.Contains(era))
            {
                output.Add(era);
            }
        }

        output.Sort();
        return output.ToArray();
    }

    /// <summary>Stores an era key encrypted under <paramref name="vaultKey"/>.</summary>
    public void Put(long era, byte[] key, byte[] vaultKey)
    {
        var eraNumber = EnsureValidEra(era);
        CheckVaultKey(vaultKey);
        if (key is null || key.Length != 32)
        {
            throw new EpochStoreException("key must be exactly 32 bytes");
        }

        _ = RunLocked(() =>
        {
            PutLocked(eraNumber, key, vaultKey);
            return true;
        });
    }

    private void PutLocked(long era, byte[] key, byte[] vaultKey)
    {
        if (_destroyed.Contains(era) || _pending.Contains(era))
        {
            throw new EpochStoreException("cannot resurrect a destroyed or pending-destroy era");
        }

        var filePath = EraFilePath(Root, era);
        if (PathExistsAny(filePath))
        {
            throw new EpochStoreException("era already stored");
        }

        byte[] nonce;
        try
        {
            nonce = Bytes.RandomBytes(12);
        }
        catch (Exception)
        {
            throw new EpochStoreException("failed to write era file");
        }

        var ciphertext = AesGcmCore.TryEncrypt(vaultKey, nonce, key, Bytes.UInt64BE((ulong)era));
        if (ciphertext is null)
        {
            throw new EpochStoreException("failed to write era file");
        }

        var data = Bytes.ConcatBytes(nonce, ciphertext);
        try
        {
            AtomicWrite(filePath, data);
        }
        catch (Exception)
        {
            throw new EpochStoreException("failed to write era file");
        }
    }

    /// <summary>Generates and stores a random era key.</summary>
    public byte[] Create(long era, byte[] vaultKey)
    {
        byte[] key;
        try
        {
            key = Bytes.RandomBytes(32);
        }
        catch (Exception)
        {
            throw new EpochStoreException("random source failed");
        }

        Put(era, key, vaultKey);
        return key;
    }

    /// <summary>Wipes one era's stored bytes and tombstones it.</summary>
    public bool Destroy(long era, byte[] vaultKey)
    {
        var eraNumber = EnsureValidEra(era);
        CheckVaultKey(vaultKey);
        return RunLocked(() =>
        {
            if (_destroyed.Contains(eraNumber))
            {
                return false;
            }

            var output = DestroyLocked([eraNumber], vaultKey);
            return output.Length == 1;
        });
    }

    /// <summary>Decrypts an era key, enforcing <paramref name="current"/>/window when supplied.</summary>
    public byte[] Get(long era, byte[] vaultKey, long? current)
    {
        var eraNumber = EnsureValidEra(era);
        CheckVaultKey(vaultKey);
        return RunLocked(() =>
        {
            if (current is { } currentValue && currentValue < 0)
            {
                throw new EpochStoreException("invalid current value");
            }

            return GetLocked(eraNumber, vaultKey, current);
        });
    }

    private byte[] GetLocked(long era, byte[] vaultKey, long? current)
    {
        if (_destroyed.Contains(era))
        {
            throw new EpochStoreException("era has been destroyed");
        }

        if (_pending.Contains(era))
        {
            throw new EpochStoreException("era destruction is pending");
        }

        if (current is { } currentValue)
        {
            if (era > currentValue)
            {
                throw new EpochStoreException("era is in the future");
            }

            if (era < currentValue - Window)
            {
                throw new EpochStoreException("era outside retained window");
            }
        }

        return ReadEraKey(era, vaultKey);
    }

    private byte[] ReadEraKey(long era, byte[] vaultKey)
    {
        var filePath = EraFilePath(Root, era);
        FileStream stream;
        try
        {
            stream = OpenRegularFile(filePath);
        }
        catch (OpenRegularFileException error) when (error.IsNotFound)
        {
            throw new EpochStoreException("unknown era");
        }
        catch (OpenRegularFileException error)
        {
            throw new EpochStoreException(error.Message);
        }

        byte[] data;
        using (stream)
        {
            try
            {
                using var memory = new MemoryStream();
                stream.CopyTo(memory);
                data = memory.ToArray();
            }
            catch (Exception)
            {
                throw new EpochStoreException("cannot read era file");
            }
        }

        if (data.Length < 12)
        {
            throw new EpochStoreException("corrupt era file");
        }

        var nonce = data.AsSpan(0, 12).ToArray();
        var ciphertext = data.AsSpan(12).ToArray();
        var key = AesGcmCore.TryDecrypt(vaultKey, nonce, ciphertext, Bytes.UInt64BE((ulong)era));
        if (key is null)
        {
            throw new EpochStoreException("decryption failed");
        }

        if (key.Length != 32)
        {
            throw new EpochStoreException("decrypted key has invalid length");
        }

        return key;
    }

    /// <summary>Destroys eras older than <c>current - window</c>.</summary>
    public long[] Prune(long current, byte[] vaultKey)
    {
        if (current < 0)
        {
            throw new EpochStoreException("invalid current value");
        }

        CheckVaultKey(vaultKey);
        var threshold = current - Window;
        if (threshold <= 1)
        {
            return [];
        }

        return RunLocked(() =>
        {
            var eras = ErasLocked();
            var candidates = new SortedSet<long>();
            foreach (var era in eras)
            {
                if (era < threshold)
                {
                    candidates.Add(era);
                }
            }

            foreach (var era in _pending)
            {
                if (era < threshold)
                {
                    candidates.Add(era);
                }
            }

            if (candidates.Count == 0)
            {
                return [];
            }

            return DestroyLocked(candidates.ToArray(), vaultKey);
        });
    }

    private long[] DestroyLocked(long[] eras, byte[] vaultKey)
    {
        foreach (var era in eras)
        {
            if (_pending.Contains(era))
            {
                if (!_pendingProofs.TryGetValue(era, out var proof))
                {
                    throw new EpochStoreException("pending era has no completion proof");
                }

                if (!ConstantTimeStringEqual(proof, PendingProof(vaultKey, era)))
                {
                    throw new EpochStoreException("invalid pending completion proof");
                }
            }
            else
            {
                _ = GetLocked(era, vaultKey, null);
            }
        }

        var destroyedNow = new List<long>();
        foreach (var era in eras)
        {
            var filePath = EraFilePath(Root, era);
            if (!_pending.Contains(era))
            {
                _pending.Add(era);
                _pendingProofs[era] = PendingProof(vaultKey, era);
                try
                {
                    SaveIndex();
                }
                catch (EpochStoreException)
                {
                    _pending.Remove(era);
                    _pendingProofs.Remove(era);
                    throw;
                }
            }

            if (PathExistsAny(filePath))
            {
                FileStream stream;
                try
                {
                    stream = OpenRegularFile(filePath);
                }
                catch (Exception)
                {
                    throw new EpochStoreException("failed to delete era file");
                }

                long size;
                try
                {
                    size = stream.Length;
                }
                catch (Exception)
                {
                    stream.Dispose();
                    throw new EpochStoreException("failed to delete era file");
                }

                try
                {
                    var zeros = new byte[checked((int)size)];
                    stream.Position = 0;
                    stream.Write(zeros);
                    stream.Flush(flushToDisk: true);
                }
                catch (Exception)
                {
                    stream.Dispose();
                    throw new EpochStoreException("zero-progress write while destroying era data");
                }

                stream.Dispose();
                try
                {
                    File.Delete(filePath);
                }
                catch (FileNotFoundException)
                {
                    // Already gone.
                }
                catch (DirectoryNotFoundException)
                {
                    // Already gone.
                }
                catch (Exception)
                {
                    throw new EpochStoreException("failed to delete era file");
                }
            }

            _destroyed.Add(era);
            _pending.Remove(era);
            _pendingProofs.Remove(era);
            try
            {
                SaveIndex();
            }
            catch (EpochStoreException)
            {
                _destroyed.Remove(era);
                _pending.Add(era);
                _pendingProofs[era] = PendingProof(vaultKey, era);
                throw;
            }

            destroyedNow.Add(era);
        }

        destroyedNow.Sort();
        return destroyedNow.ToArray();
    }
}
