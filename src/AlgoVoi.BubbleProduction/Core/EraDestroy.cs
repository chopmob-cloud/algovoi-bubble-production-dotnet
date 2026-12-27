using System.Collections.Concurrent;
using System.Globalization;
using System.Text;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Classification of a custodian-bound era-store refusal.</summary>
public enum EraDestroyErrorKind
{
    /// <summary>Base era-store refusal.</summary>
    Base,
    /// <summary>The store or custodian has no key for an era.</summary>
    Unknown,
    /// <summary>The era key has been terminally destroyed.</summary>
    Destroyed,
    /// <summary>A destroy is pending or was interrupted.</summary>
    Pending,
    /// <summary>A custodian is missing required capabilities.</summary>
    Unsupported,
    /// <summary>The custodian failed or refused an operation.</summary>
    Custodian,
    /// <summary>An epoch-store or lock refusal surfaced by the store lock.</summary>
    Store,
    /// <summary>An operating-system error raised while preparing the store root.</summary>
    Io,
    /// <summary>Prune destroyed some eras but failed on others.</summary>
    PruneIncomplete,
}

/// <summary>Details for <see cref="EraDestroyErrorKind.PruneIncomplete"/>.</summary>
public sealed class PruneIncompleteError
{
    internal PruneIncompleteError(
        string message,
        IReadOnlyList<long> destroyed,
        IReadOnlyDictionary<long, EraDestroyException> failures)
    {
        Message = message;
        Destroyed = destroyed;
        Failures = failures;
    }

    /// <summary>Reference message, e.g. <c>prune incomplete: destroyed 2; failed 1 (CustodianError)</c>.</summary>
    public string Message { get; }

    /// <summary>Eras destroyed before the failure.</summary>
    public IReadOnlyList<long> Destroyed { get; }

    /// <summary>Failed eras mapped to their refusal.</summary>
    public IReadOnlyDictionary<long, EraDestroyException> Failures { get; }
}

/// <summary>Base error for the custodian-bound era store and its typed classifications.</summary>
public sealed class EraDestroyException : Exception
{
    public EraDestroyException(EraDestroyErrorKind kind, string message) : base(message)
    {
        Kind = kind;
    }

    private EraDestroyException(PruneIncompleteError detail) : base(detail.Message)
    {
        Kind = EraDestroyErrorKind.PruneIncomplete;
        PruneDetail = detail;
    }

    /// <summary>The refusal class.</summary>
    public EraDestroyErrorKind Kind { get; }

    /// <summary>Composite prune details when <see cref="Kind"/> is <see cref="EraDestroyErrorKind.PruneIncomplete"/>.</summary>
    public PruneIncompleteError? PruneDetail { get; }

    /// <summary>Returns the human-readable refusal message.</summary>
    public string MessageText => Message;

    /// <summary>Returns the reference error class name.</summary>
    public string ErrorName => Kind switch
    {
        EraDestroyErrorKind.PruneIncomplete => "PruneIncompleteError",
        EraDestroyErrorKind.Unknown => "EraUnknownError",
        EraDestroyErrorKind.Destroyed => "EraDestroyedError",
        EraDestroyErrorKind.Pending => "EraDestroyPendingError",
        EraDestroyErrorKind.Unsupported => "CustodianUnsupported",
        EraDestroyErrorKind.Base => "EraDestroyError",
        EraDestroyErrorKind.Custodian => "CustodianError",
        EraDestroyErrorKind.Store => "StoreError",
        EraDestroyErrorKind.Io => "PathError",
        _ => "EraDestroyError",
    };

    /// <summary>Matches Go's <c>isEraDestroyError</c> classification.</summary>
    public bool IsEraDestroyError => Kind switch
    {
        EraDestroyErrorKind.Base => true,
        EraDestroyErrorKind.Unknown => true,
        EraDestroyErrorKind.Destroyed => true,
        EraDestroyErrorKind.Pending => true,
        EraDestroyErrorKind.Unsupported => true,
        EraDestroyErrorKind.PruneIncomplete => true,
        _ => false,
    };

    /// <summary>Reports whether this is an unknown-era refusal.</summary>
    public bool IsUnknown => Kind == EraDestroyErrorKind.Unknown;

    /// <summary>Reports whether this is a destroyed-era refusal.</summary>
    public bool IsDestroyed => Kind == EraDestroyErrorKind.Destroyed;

    /// <summary>Reports whether this is a custodian failure.</summary>
    public bool IsCustodian => Kind == EraDestroyErrorKind.Custodian;

    /// <summary>Builds the composite prune-incomplete refusal with reference formatting.</summary>
    public static EraDestroyException PruneIncomplete(
        IReadOnlyList<long> destroyed,
        IReadOnlyDictionary<long, EraDestroyException> failures)
    {
        var destroyedText = destroyed.Count == 0
            ? "none"
            : string.Join(", ", destroyed.Select(era => era.ToString(CultureInfo.InvariantCulture)));
        var failureParts = failures
            .OrderBy(pair => pair.Key)
            .Select(pair =>
                $"{pair.Key.ToString(CultureInfo.InvariantCulture)} ({pair.Value.ErrorName})");
        var message = $"prune incomplete: destroyed {destroyedText}; failed {string.Join(", ", failureParts)}";
        var failuresCopy = new SortedDictionary<long, EraDestroyException>();
        foreach (var pair in failures)
        {
            failuresCopy[pair.Key] = pair.Value;
        }

        return new EraDestroyException(new PruneIncompleteError(message, destroyed.ToArray(), failuresCopy));
    }
}

/// <summary>
/// Constants and validation helpers shared by the custodian-bound era store.
/// </summary>
public static class EraDestroy
{
    /// <summary>Status: the era key is alive.</summary>
    public const string StatusAlive = "alive";

    /// <summary>Status: the era key has been terminally destroyed.</summary>
    public const string StatusDestroyed = "destroyed";

    /// <summary>Status: destruction is pending or was interrupted.</summary>
    public const string StatusPending = "pending";

    /// <summary>Status: the era is unknown to this store/custodian.</summary>
    public const string StatusUnknown = "unknown";

    /// <summary>Capabilities every custodian must provide.</summary>
    public static readonly string[] RequiredCapabilities = ["era-bound-key", "terminal-destroy"];

    internal const string SealMagicText = "BUBBLE-ERA-DESTROY-V1\0";

    internal const int NonceBytes = 12;
    internal const int TagBytes = 16;

    internal static readonly byte[] SealMagic = Encoding.ASCII.GetBytes(SealMagicText);

    internal static void CheckEra(long era)
    {
        if (era <= 0)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "era must be an integer in [1, 2**64 - 1]");
        }
    }

    internal static void CheckEpochHabitat(long epoch, byte[]? habitat)
    {
        if (epoch < 1 || epoch > BubbleLife.LifeMaxEpoch)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "epoch must be an integer in [1, MAX_EPOCH]");
        }

        if (habitat is null)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Base, "habitat must be bytes");
        }

        if (habitat.LongLength > uint.MaxValue)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Base, "habitat is too long");
        }
    }

    internal static byte[] CheckStoreId(byte[]? storeId)
    {
        if (storeId is null || storeId.Length != 32)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store_id must be exactly 32 bytes");
        }

        return (byte[])storeId.Clone();
    }

    internal static byte[] SealAad(byte[] storeId, long era, long epoch, byte[] habitat) =>
        Bytes.ConcatBytes(
            Bytes.Utf8("bubble-era-destroy-v1|"),
            storeId,
            Bytes.UInt64BE((ulong)era),
            Bytes.UInt64BE((ulong)epoch),
            Bytes.UInt32BE((uint)habitat.Length),
            habitat);
}

/// <summary>The boundary that holds per-era keys and destroys them terminally.</summary>
public interface EraDestroyCustodian
{
    /// <summary>Returns the capability names this custodian provides.</summary>
    IReadOnlyList<string> Capabilities();

    /// <summary>Creates a fresh independent era key.</summary>
    void Create(byte[] storeId, long era);

    /// <summary>Encrypts plaintext under the custodian-held era key.</summary>
    byte[] Seal(byte[] storeId, long era, byte[] plaintext, long epoch, byte[] habitat);

    /// <summary>Decrypts a blob under the custodian-held era key.</summary>
    byte[] Open(byte[] storeId, long era, byte[] blob, long epoch, byte[] habitat);

    /// <summary>Terminally destroys the era key; returns true only if this call did it.</summary>
    bool Destroy(byte[] storeId, long era);

    /// <summary>Reports the custodian-authoritative status.</summary>
    string Status(byte[] storeId, long era);

    /// <summary>Wipes and closes the custodian.</summary>
    void Close();
}

/// <summary>Options for <see cref="ReferenceCustodian"/>.</summary>
public sealed class ReferenceCustodianOptions
{
    /// <summary>Must be true to acknowledge the custodian is an in-process test double.</summary>
    public bool AllowInsecureSandbox { get; init; }
}

/// <summary>In-memory custodian for tests and demos only.</summary>
public sealed class ReferenceCustodian : EraDestroyCustodian
{
    private readonly object _gate = new();
    private readonly Dictionary<string, byte[]> _keys = [];
    private readonly HashSet<string> _destroyed = [];
    private bool _closed;

    /// <summary>
    /// Constructs the in-process test custodian; refuses unless
    /// <c>allowInsecureSandbox</c> is true.
    /// </summary>
    public ReferenceCustodian(ReferenceCustodianOptions? options = null)
    {
        if (options is null || !options.AllowInsecureSandbox)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Custodian,
                "ReferenceCustodian is a test double; pass allowInsecureSandbox=True");
        }
    }

    internal static string EntryKeyText(byte[] storeId, long era)
    {
        var id = EraDestroy.CheckStoreId(storeId);
        EraDestroy.CheckEra(era);
        return $"{Bytes.BytesToHex(id)}:{era.ToString(CultureInfo.InvariantCulture)}";
    }

    internal int StoredKeyCount
    {
        get
        {
            lock (_gate)
            {
                return _keys.Count;
            }
        }
    }

    internal byte[]? PeekStoredKey(byte[] storeId, long era)
    {
        var key = EntryKeyText(storeId, era);
        lock (_gate)
        {
            return _keys.TryGetValue(key, out var bytes) ? (byte[])bytes.Clone() : null;
        }
    }

    internal void RemoveStoredKey(byte[] storeId, long era)
    {
        var key = EntryKeyText(storeId, era);
        lock (_gate)
        {
            _keys.Remove(key);
        }
    }

    private void RequireOpen()
    {
        if (_closed)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Custodian, "custodian is closed");
        }
    }

    private static byte[] KeyFor(Dictionary<string, byte[]> keys, HashSet<string> destroyed, string key)
    {
        if (destroyed.Contains(key))
        {
            throw new EraDestroyException(EraDestroyErrorKind.Destroyed, "era has been destroyed");
        }

        if (!keys.TryGetValue(key, out var bytes))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Unknown,
                "era key does not exist in the custodian");
        }

        return bytes;
    }

    /// <inheritdoc />
    public IReadOnlyList<string> Capabilities() =>
        ["era-bound-key", "terminal-destroy", "reference-sandbox"];

    /// <inheritdoc />
    public void Create(byte[] storeId, long era)
    {
        lock (_gate)
        {
            RequireOpen();
            var key = EntryKeyText(storeId, era);
            if (_destroyed.Contains(key))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Destroyed,
                    "cannot re-create a destroyed era");
            }

            if (_keys.ContainsKey(key))
            {
                return;
            }

            byte[] keyBytes;
            try
            {
                keyBytes = Bytes.RandomBytes(32);
            }
            catch (Exception)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Custodian, "random source failed");
            }

            _keys[key] = keyBytes;
        }
    }

    /// <inheritdoc />
    public byte[] Seal(
        byte[] storeId,
        long era,
        byte[] plaintext,
        long epoch,
        byte[] habitat)
    {
        lock (_gate)
        {
            RequireOpen();
            var id = EraDestroy.CheckStoreId(storeId);
            EraDestroy.CheckEra(era);
            var key = EntryKeyText(id, era);
            var keyBytes = KeyFor(_keys, _destroyed, key);
            if (plaintext is null)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Custodian, "plaintext must be bytes");
            }

            try
            {
                EraDestroy.CheckEpochHabitat(epoch, habitat);
            }
            catch (EraDestroyException error)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    $"seal refused: {error.Message}");
            }

            var aad = EraDestroy.SealAad(id, era, epoch, habitat!);
            byte[] nonce;
            try
            {
                nonce = Bytes.RandomBytes(EraDestroy.NonceBytes);
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "seal refused: random source failed");
            }

            var ciphertext = AesGcmCore.TryEncrypt(keyBytes, nonce, plaintext, aad);
            if (ciphertext is null)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "seal refused: encryption failed");
            }

            return Bytes.ConcatBytes(EraDestroy.SealMagic, nonce, ciphertext);
        }
    }

    /// <inheritdoc />
    public byte[] Open(
        byte[] storeId,
        long era,
        byte[] blob,
        long epoch,
        byte[] habitat)
    {
        lock (_gate)
        {
            RequireOpen();
            var id = EraDestroy.CheckStoreId(storeId);
            EraDestroy.CheckEra(era);
            var key = EntryKeyText(id, era);
            var keyBytes = KeyFor(_keys, _destroyed, key);
            if (blob is null)
            {
                throw new EraDestroyException(EraDestroyErrorKind.Custodian, "blob must be bytes");
            }

            try
            {
                EraDestroy.CheckEpochHabitat(epoch, habitat);
            }
            catch (EraDestroyException error)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    $"open refused: {error.Message}");
            }

            if (blob.Length < EraDestroy.SealMagic.Length + EraDestroy.NonceBytes + EraDestroy.TagBytes ||
                !Bytes.ConstantTimeEqual(
                    blob.AsSpan(0, EraDestroy.SealMagic.Length).ToArray(),
                    EraDestroy.SealMagic))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "open refused: blob is not a valid era-destroy seal");
            }

            var nonce = blob.AsSpan(EraDestroy.SealMagic.Length, EraDestroy.NonceBytes).ToArray();
            var ciphertext = blob.AsSpan(EraDestroy.SealMagic.Length + EraDestroy.NonceBytes).ToArray();
            var aad = EraDestroy.SealAad(id, era, epoch, habitat!);
            return AesGcmCore.TryDecrypt(keyBytes, nonce, ciphertext, aad)
                ?? throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "open refused: decryption failed");
        }
    }

    /// <inheritdoc />
    public bool Destroy(byte[] storeId, long era)
    {
        lock (_gate)
        {
            RequireOpen();
            var key = EntryKeyText(storeId, era);
            if (_destroyed.Contains(key))
            {
                return false;
            }

            if (!_keys.Remove(key, out var keyBytes))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Unknown,
                    "era key does not exist in the custodian");
            }

            Bytes.Zeroize(keyBytes);
            _destroyed.Add(key);
            return true;
        }
    }

    /// <inheritdoc />
    public string Status(byte[] storeId, long era)
    {
        lock (_gate)
        {
            RequireOpen();
            var key = EntryKeyText(storeId, era);
            if (_destroyed.Contains(key))
            {
                return EraDestroy.StatusDestroyed;
            }

            if (_keys.ContainsKey(key))
            {
                return EraDestroy.StatusAlive;
            }

            return EraDestroy.StatusUnknown;
        }
    }

    /// <inheritdoc />
    public void Close()
    {
        lock (_gate)
        {
            if (_closed)
            {
                return;
            }

            foreach (var keyBytes in _keys.Values)
            {
                Bytes.Zeroize(keyBytes);
            }

            _keys.Clear();
            _closed = true;
        }
    }
}

/// <summary>
/// An era store backed by an <see cref="EraDestroyCustodian"/>. Era keys live
/// only in the custodian; the store directory holds a random <c>store_id</c>,
/// era sets and tombstones, never key material.
/// </summary>
public sealed class DestroyableEraStore
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> EdStoreLocks = new();
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly EraDestroyCustodian _custodian;
    private readonly string _indexPath;
    private Action<EraDestroyIndex>? _saveOverride;

    /// <summary>
    /// Opens or creates a custodian-bound store (<paramref name="window"/>
    /// defaults to 64).
    /// </summary>
    public DestroyableEraStore(string root, EraDestroyCustodian custodian, long? window = null)
    {
        var effectiveWindow = window ?? 64;
        if (effectiveWindow < 1)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "window must be an integer >= 1");
        }

        if (custodian is null)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Unsupported,
                "custodian must implement EraDestroyCustodian");
        }

        var capabilities = custodian.Capabilities() ?? [];
        var hasAll = EraDestroy.RequiredCapabilities.All(required => capabilities.Contains(required));
        if (!hasAll)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Unsupported,
                "custodian does not provide the required capabilities: era-bound-key, terminal-destroy");
        }

        if (IsSymlink(root))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store root must not be a symlink");
        }

        try
        {
            Directory.CreateDirectory(root);
        }
        catch (Exception error)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Io, error.Message);
        }

        if (IsSymlink(root))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store root must not be a symlink");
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
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    "cannot restrict store root permissions");
            }
        }

        Root = root;
        Window = effectiveWindow;
        _custodian = custodian;
        _indexPath = System.IO.Path.Combine(root, EpochStore.EpochIndexName);

        WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            if (!PathExistsAny(_indexPath))
            {
                byte[] storeId;
                try
                {
                    storeId = Bytes.RandomBytes(32);
                }
                catch (Exception)
                {
                    throw new EraDestroyException(
                        EraDestroyErrorKind.Base,
                        "random source failed");
                }

                SaveDirect(new EraDestroyIndex(storeId));
            }
            else
            {
                _ = Load();
            }

            return true;
        }));
    }

    /// <summary>Store root directory.</summary>
    public string Root { get; }

    /// <summary>Retained window in eras.</summary>
    public long Window { get; }

    internal sealed class EraDestroyIndex
    {
        public EraDestroyIndex(byte[] storeId)
        {
            StoreId = storeId;
        }

        public byte[] StoreId { get; }

        public SortedSet<long> Eras { get; } = [];

        public SortedSet<long> Destroyed { get; } = [];

        public SortedSet<long> Pending { get; } = [];
    }

    /// <summary>Test seam: installs a custom save override.</summary>
    internal void SetSaveOverride(Action<EraDestroyIndex>? hook)
    {
        _saveOverride = hook;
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

    private static T WithEdLock<T>(string root, Func<T> callback)
    {
        var key = EpochStore.LockKey(root);
        var semaphore = EdStoreLocks.GetOrAdd(key, _ => new SemaphoreSlim(1, 1));
        semaphore.Wait();
        try
        {
            return callback();
        }
        finally
        {
            semaphore.Release();
        }
    }

    private EraDestroyIndex Load()
    {
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(_indexPath);
        }
        catch (FileNotFoundException)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index is missing");
        }
        catch (DirectoryNotFoundException)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index is missing");
        }
        catch (Exception)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "cannot read store index");
        }

        return IndexFromBytes(raw);
    }

    private void SaveDirect(EraDestroyIndex index) => SaveIndexFile(_indexPath, index);

    private void Save(EraDestroyIndex index)
    {
        if (_saveOverride is null)
        {
            SaveDirect(index);
            return;
        }

        try
        {
            _saveOverride(index);
        }
        catch (EraDestroyException error) when (error.IsEraDestroyError)
        {
            throw;
        }
        catch (Exception)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "cannot save store index");
        }
    }

    private static void RequireReadable(EraDestroyIndex index, long era)
    {
        if (index.Destroyed.Contains(era))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Destroyed,
                "era has been destroyed");
        }

        if (index.Pending.Contains(era))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Pending,
                "era destruction is pending");
        }

        if (!index.Eras.Contains(era))
        {
            throw new EraDestroyException(EraDestroyErrorKind.Unknown, "unknown era");
        }
    }

    private void RecordCustodianDestroyed(long era)
    {
        EraDestroyIndex index;
        try
        {
            index = Load();
        }
        catch (EraDestroyException)
        {
            return;
        }

        var changed = false;
        if (index.Eras.Remove(era))
        {
            changed = true;
        }

        if (index.Pending.Remove(era))
        {
            changed = true;
        }

        if (index.Destroyed.Add(era))
        {
            changed = true;
        }

        if (changed)
        {
            try
            {
                Save(index);
            }
            catch (EraDestroyException)
            {
                // Best-effort tombstone repair.
            }
        }
    }

    /// <summary>Returns the random store id persisted in the index.</summary>
    public byte[] StoreId() =>
        WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () => (byte[])Load().StoreId.Clone()));

    /// <summary>Reports the custodian-authoritative status of an era.</summary>
    public string Status(long era)
    {
        EraDestroy.CheckEra(era);
        return WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            if (index.Destroyed.Contains(era))
            {
                return EraDestroy.StatusDestroyed;
            }

            if (index.Pending.Contains(era))
            {
                return EraDestroy.StatusPending;
            }

            if (!index.Eras.Contains(era))
            {
                return EraDestroy.StatusUnknown;
            }

            string custodianStatus;
            try
            {
                custodianStatus = _custodian.Status(index.StoreId, era);
            }
            catch (EraDestroyException error) when (error.IsUnknown)
            {
                return EraDestroy.StatusUnknown;
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian status failed");
            }

            return custodianStatus switch
            {
                EraDestroy.StatusAlive => EraDestroy.StatusAlive,
                EraDestroy.StatusPending => EraDestroy.StatusPending,
                EraDestroy.StatusDestroyed => RecordAndReturnDestroyed(era),
                EraDestroy.StatusUnknown => EraDestroy.StatusUnknown,
                _ => throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian returned an unknown status value"),
            };
        }));
    }

    private string RecordAndReturnDestroyed(long era)
    {
        RecordCustodianDestroyed(era);
        return EraDestroy.StatusDestroyed;
    }

    /// <summary>Returns the index eras whose custodian status is alive.</summary>
    public long[] Eras()
    {
        var candidates = WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            return index.Eras
                .Where(era => !index.Pending.Contains(era))
                .ToArray();
        }));
        var output = new List<long>();
        foreach (var era in candidates)
        {
            if (Status(era) == EraDestroy.StatusAlive)
            {
                output.Add(era);
            }
        }

        return output.ToArray();
    }

    /// <summary>Asks the custodian for a fresh independent era key and records the era.</summary>
    public void Create(long era)
    {
        EraDestroy.CheckEra(era);
        _ = WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            if (index.Destroyed.Contains(era))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Destroyed,
                    "cannot re-create a destroyed era");
            }

            if (index.Pending.Contains(era))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Pending,
                    "era destruction is pending");
            }

            if (index.Eras.Contains(era))
            {
                throw new EraDestroyException(EraDestroyErrorKind.Base, "era already exists");
            }

            try
            {
                _custodian.Create(index.StoreId, era);
            }
            catch (EraDestroyException error) when (error.IsEraDestroyError)
            {
                throw;
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian create failed");
            }

            index.Eras.Add(era);
            try
            {
                Save(index);
            }
            catch (EraDestroyException error) when (error.IsEraDestroyError)
            {
                throw;
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    "cannot save store index");
            }

            return true;
        }));
    }

    /// <summary>Encrypts plaintext under the custodian-held era key.</summary>
    public byte[] Seal(long era, byte[] plaintext, long epoch, byte[] habitat)
    {
        EraDestroy.CheckEra(era);
        EraDestroy.CheckEpochHabitat(epoch, habitat);
        if (plaintext is null)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Base, "plaintext must be bytes");
        }

        return WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            RequireReadable(index, era);
            byte[]? blob;
            try
            {
                blob = _custodian.Seal(index.StoreId, era, plaintext, epoch, habitat);
            }
            catch (EraDestroyException error)
            {
                if (error.IsDestroyed)
                {
                    RecordCustodianDestroyed(era);
                }

                if (error.IsEraDestroyError)
                {
                    throw;
                }

                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian seal failed");
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian seal failed");
            }

            if (blob is null)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian returned a non-bytes blob");
            }

            return blob;
        }));
    }

    /// <summary>Decrypts a blob under the custodian-held era key.</summary>
    public byte[] Open(long era, byte[] blob, long epoch, byte[] habitat)
    {
        EraDestroy.CheckEra(era);
        EraDestroy.CheckEpochHabitat(epoch, habitat);
        if (blob is null)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Base, "blob must be bytes");
        }

        return WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            RequireReadable(index, era);
            byte[]? plaintext;
            try
            {
                plaintext = _custodian.Open(index.StoreId, era, blob, epoch, habitat);
            }
            catch (EraDestroyException error)
            {
                if (error.IsDestroyed)
                {
                    RecordCustodianDestroyed(era);
                }

                if (error.IsEraDestroyError)
                {
                    throw;
                }

                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian open failed");
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian open failed");
            }

            if (plaintext is null)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian returned non-bytes plaintext");
            }

            return plaintext;
        }));
    }

    /// <summary>Terminally destroys the era key and records a tombstone.</summary>
    public bool Destroy(long era)
    {
        EraDestroy.CheckEra(era);
        var destroyedNow = false;
        _ = WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            if (index.Destroyed.Contains(era))
            {
                destroyedNow = false;
                return true;
            }

            if (!index.Eras.Contains(era) && !index.Pending.Contains(era))
            {
                string custodianStatus;
                try
                {
                    custodianStatus = _custodian.Status(index.StoreId, era);
                }
                catch (EraDestroyException error) when (error.IsUnknown)
                {
                    custodianStatus = EraDestroy.StatusUnknown;
                }
                catch (Exception)
                {
                    throw new EraDestroyException(
                        EraDestroyErrorKind.Custodian,
                        "custodian status failed");
                }

                if (custodianStatus == EraDestroy.StatusDestroyed)
                {
                    index.Destroyed.Add(era);
                    Save(index);
                    return true;
                }

                if (custodianStatus == EraDestroy.StatusAlive ||
                    custodianStatus == EraDestroy.StatusPending)
                {
                    index.Eras.Add(era);
                }
                else if (custodianStatus == EraDestroy.StatusUnknown)
                {
                    throw new EraDestroyException(EraDestroyErrorKind.Unknown, "unknown era");
                }
                else
                {
                    throw new EraDestroyException(
                        EraDestroyErrorKind.Custodian,
                        "custodian returned an unknown status value");
                }
            }

            if (!index.Pending.Contains(era))
            {
                index.Pending.Add(era);
                Save(index);
            }

            try
            {
                destroyedNow = _custodian.Destroy(index.StoreId, era);
            }
            catch (EraDestroyException error) when (error.IsUnknown)
            {
                destroyedNow = false;
            }
            catch (EraDestroyException error) when (error.IsEraDestroyError)
            {
                _ = error;
                throw;
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian destroy failed");
            }

            string status;
            try
            {
                status = _custodian.Status(index.StoreId, era);
            }
            catch (EraDestroyException error) when (error.IsUnknown)
            {
                status = EraDestroy.StatusUnknown;
            }
            catch (Exception)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian status failed");
            }

            if (status == EraDestroy.StatusAlive || status == EraDestroy.StatusPending)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian did not report the era as destroyed after destroy");
            }

            if (status != EraDestroy.StatusDestroyed && status != EraDestroy.StatusUnknown)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian returned an unknown status value");
            }

            if (status == EraDestroy.StatusUnknown && !destroyedNow)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Custodian,
                    "custodian did not confirm destruction; era left pending");
            }

            index.Eras.Remove(era);
            index.Pending.Remove(era);
            index.Destroyed.Add(era);
            Save(index);
            return true;
        }));
        return destroyedNow;
    }

    /// <summary>Destroys eras older than <c>current - window</c>, attempting every candidate.</summary>
    public long[] Prune(long current)
    {
        if (current < 0)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "current must be a non-negative integer");
        }

        var threshold = current - Window;
        if (threshold <= 1)
        {
            return [];
        }

        var candidates = WithEdLock(Root, () => EpochStore.WithStoreLock(Root, () =>
        {
            var index = Load();
            return index.Eras
                .Where(era => era < threshold)
                .ToArray();
        }));
        var destroyed = new List<long>();
        var failures = new SortedDictionary<long, EraDestroyException>();
        foreach (var era in candidates)
        {
            try
            {
                if (Destroy(era))
                {
                    destroyed.Add(era);
                }
            }
            catch (EraDestroyException error) when (error.IsEraDestroyError || error.IsCustodian)
            {
                failures[era] = error;
            }
            catch (EraDestroyException)
            {
                throw;
            }
        }

        if (failures.Count > 0)
        {
            throw EraDestroyException.PruneIncomplete(destroyed, failures);
        }

        return destroyed.ToArray();
    }

    internal static void SaveIndexFile(string indexPath, EraDestroyIndex index)
    {
        var raw = IndexToJson(index);
        try
        {
            EpochStore.AtomicWrite(indexPath, raw);
        }
        catch (Exception)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "cannot save store index");
        }
    }

    private static string JoinEras(IEnumerable<long> eras) =>
        string.Join(",", eras.Select(era => era.ToString(CultureInfo.InvariantCulture)));

    private static byte[] IndexToJson(EraDestroyIndex index)
    {
        var payload =
            "{" +
            "\"version\":1," +
            $"\"store_id\":\"{Bytes.BytesToHex(index.StoreId)}\"," +
            $"\"eras\":[{JoinEras(index.Eras)}]," +
            $"\"destroyed\":[{JoinEras(index.Destroyed)}]," +
            $"\"pending\":[{JoinEras(index.Pending)}]" +
            "}";
        return Bytes.Utf8(payload);
    }

    private static bool JsonNumberIsOne(CanonValue? value)
    {
        if (value is null)
        {
            return false;
        }

        return value.Kind switch
        {
            CanonKind.Int => value.IntValue == 1,
            CanonKind.BigInt => value.BigIntValue == 1,
            CanonKind.Float => value.FloatValue == 1.0,
            _ => false,
        };
    }

    private static SortedSet<long> IndexReadSet(CanonValue obj, string name)
    {
        if (!obj.ObjectValue.TryGetValue(name, out var value) || value.Kind != CanonKind.Array)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                $"store index field {name} is invalid");
        }

        var output = new SortedSet<long>();
        foreach (var item in value.ArrayValue)
        {
            if (item.Kind != CanonKind.Int || item.IntValue <= 0)
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    $"store index field {name} has an invalid era");
            }

            if (!output.Add(item.IntValue))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    $"store index field {name} has a duplicate");
            }
        }

        return output;
    }

    private static EraDestroyIndex IndexFromBytes(byte[] raw)
    {
        string text;
        try
        {
            text = StrictUtf8.GetString(raw);
        }
        catch (Exception)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Base, "store index is corrupt");
        }

        CanonValue obj;
        try
        {
            obj = Canon.Loads(text);
        }
        catch (CanonException error) when (error.Message == "top level JSON value must be an object")
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index has an unsupported version");
        }
        catch (Exception)
        {
            throw new EraDestroyException(EraDestroyErrorKind.Base, "store index is corrupt");
        }

        if (!JsonNumberIsOne(
                obj.ObjectValue.TryGetValue("version", out var versionValue) ? versionValue : null))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index has an unsupported version");
        }

        if (!obj.ObjectValue.TryGetValue("store_id", out var storeIdValue) ||
            storeIdValue.Kind != CanonKind.String)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index has an invalid store_id");
        }

        var storeHex = storeIdValue.StringValue.ToLowerInvariant();
        if (storeHex.Length != 64 || !storeHex.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index has an invalid store_id");
        }

        byte[] storeId;
        try
        {
            storeId = Bytes.HexToBytes(storeHex);
        }
        catch (BytesException)
        {
            throw new EraDestroyException(
                EraDestroyErrorKind.Base,
                "store index has an invalid store_id");
        }

        var eras = IndexReadSet(obj, "eras");
        var destroyed = IndexReadSet(obj, "destroyed");
        var pending = IndexReadSet(obj, "pending");
        foreach (var era in eras)
        {
            if (destroyed.Contains(era))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    "store index has inconsistent era sets");
            }
        }

        foreach (var era in pending)
        {
            if (destroyed.Contains(era) || !eras.Contains(era))
            {
                throw new EraDestroyException(
                    EraDestroyErrorKind.Base,
                    "store index has inconsistent era sets");
            }
        }

        var index = new EraDestroyIndex(storeId);
        index.Eras.UnionWith(eras);
        index.Destroyed.UnionWith(destroyed);
        index.Pending.UnionWith(pending);
        return index;
    }
}
