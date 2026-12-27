using System.Security.Cryptography;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised when a vault request is refused.</summary>
public sealed class EraVaultException : Exception
{
    /// <summary>Constructs a refusal.</summary>
    public EraVaultException(string message) : base(message)
    {
    }

    /// <summary>Constructs a refusal carrying partial prune progress.</summary>
    public EraVaultException(string message, IReadOnlyList<long>? destroyed) : base(message)
    {
        Destroyed = destroyed;
    }

    /// <summary>Partial destruction progress when a prune refused partway through.</summary>
    public IReadOnlyList<long>? Destroyed { get; }

    /// <summary>Returns the refusal message.</summary>
    public string MessageText => Message;
}

/// <summary>
/// Era vault bindings over the r12 epoch store: the legacy share-derived
/// functions. They derive a per-root, per-habitat vault key from root shares
/// and cannot make terminal destruction claims against a retained root.
/// </summary>
public static class EraVault
{
    /// <summary>Vault key suite identifier.</summary>
    public const string VaultSuite = "bubble-production-era-vault-v1";

    /// <summary>Vault key purpose.</summary>
    public const string VaultPurpose = "era-vault";

    /// <summary>Default vault retention window.</summary>
    public const long VaultWindow = 64;

    /// <summary>Derives the legacy share-derived vault key for a root and habitat.</summary>
    public static byte[] VaultKeyFromShares(
        IEnumerable<byte[]>? shards,
        CustodyMetadata? metadata,
        byte[]? habitat)
    {
        try
        {
            if (shards is null || metadata is null || habitat is null)
            {
                throw new ArgumentNullException(nameof(shards));
            }

            // Era identity is bound by the EpochStore AAD and bubble_life
            // AAD; the vault key is per root and habitat so a wrong habitat
            // cannot destroy or open an era in the same store.
            var digest = SHA256.HashData(
                Bytes.ConcatBytes(Bytes.Utf8("bubble-production-era-vault|"), habitat));
            return EraCustody.WithCustody(
                shards,
                metadata,
                custody => custody.DeriveEraKey(
                    VaultSuite,
                    1,
                    digest,
                    digest,
                    VaultPurpose));
        }
        catch (Exception)
        {
            throw new EraVaultException("era vault key derivation failed");
        }
    }

    /// <summary>Seals plaintext in the legacy share-derived vault.</summary>
    public static byte[] SealWithShares(
        byte[]? plaintext,
        string storePath,
        IEnumerable<byte[]>? shards,
        CustodyMetadata? metadata,
        long era,
        byte[]? habitat)
    {
        if (plaintext is null)
        {
            throw new EraVaultException("plaintext must be bytes");
        }

        var key = VaultKeyFromShares(shards, metadata, habitat);
        var store = OpenStore(storePath);
        try
        {
            var eraKey = ResolveEraKey(store, era, key);
            return BubbleLife.Seal(eraKey, plaintext, era, habitat!);
        }
        catch (Exception ex) when (ex is EpochStoreException or LifeException)
        {
            throw new EraVaultException($"era vault seal failed: {ex.Message}");
        }
    }

    /// <summary>Opens a blob from the legacy share-derived vault.</summary>
    public static byte[] OpenWithShares(
        byte[]? blob,
        string storePath,
        IEnumerable<byte[]>? shards,
        CustodyMetadata? metadata,
        long era,
        byte[]? habitat)
    {
        var key = VaultKeyFromShares(shards, metadata, habitat);
        var store = OpenStore(storePath);
        try
        {
            var eraKey = store.Get(era, key, null);
            return BubbleLife.Open(eraKey, blob!, era, habitat!);
        }
        catch (EpochStoreException ex)
        {
            throw new EraVaultException($"era vault open failed: {ex.Message}");
        }
        catch (LifeException ex)
        {
            throw new EraVaultException($"era vault open failed: {ex.Message}");
        }
    }

    /// <summary>Legacy share-derived vault destroy; not terminal against a retained root.</summary>
    public static bool DestroyEra(
        string storePath,
        IEnumerable<byte[]>? shards,
        CustodyMetadata? metadata,
        long era,
        byte[]? habitat)
    {
        var key = VaultKeyFromShares(shards, metadata, habitat);
        var store = OpenStore(storePath);
        try
        {
            return store.Destroy(era, key);
        }
        catch (EpochStoreException ex)
        {
            throw new EraVaultException($"era vault destroy failed: {ex.Message}");
        }
    }

    private static EpochStore OpenStore(string? storePath)
    {
        try
        {
            if (storePath is null)
            {
                throw new EpochStoreException("root must be a non-empty path");
            }

            return new EpochStore(storePath, VaultWindow);
        }
        catch (EpochStoreException ex)
        {
            throw new EraVaultException($"era vault store refused: {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new EraVaultException($"era vault store refused: {ex.Message}");
        }
    }

    private static byte[] ResolveEraKey(EpochStore store, long era, byte[] vaultKey)
    {
        try
        {
            return store.Get(era, vaultKey, null);
        }
        catch (EpochStoreException ex) when (ex.Message == "unknown era")
        {
            // Fall through and create the era key.
        }

        try
        {
            return store.Create(era, vaultKey);
        }
        catch (EpochStoreException)
        {
            return store.Get(era, vaultKey, null);
        }
    }
}

/// <summary>
/// Custodian-bound era vault with terminal destroy support.
/// The vault directory holds only <c>index.json</c> (store id, era sets and
/// tombstones). The custodian is the sole key boundary.
/// </summary>
public sealed class TerminalEraVault
{
    private readonly DestroyableEraStore _store;

    /// <summary>
    /// Opens or creates a custodian-bound vault; <paramref name="window"/>
    /// defaults to <see cref="EraVault.VaultWindow"/>.
    /// </summary>
    public TerminalEraVault(
        string storePath,
        EraDestroyCustodian? custodian,
        long? window = null)
    {
        var effectiveWindow = window ?? EraVault.VaultWindow;
        try
        {
            _store = new DestroyableEraStore(storePath, custodian!, effectiveWindow);
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault store refused: {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new EraVaultException($"era vault store refused: {ex.Message}");
        }

        Window = effectiveWindow;
    }

    /// <summary>Effective retention window.</summary>
    public long Window { get; }

    /// <summary>Returns the random store identifier.</summary>
    public byte[] StoreId()
    {
        try
        {
            return _store.StoreId();
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault store refused: {ex.Message}");
        }
    }

    /// <summary>Explicitly creates an era key slot.</summary>
    public void Create(long era)
    {
        try
        {
            _store.Create(era);
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault create failed: {ex.Message}");
        }
    }

    /// <summary>Seals plaintext, auto-creating an unknown era under the custodian.</summary>
    public byte[] Seal(byte[]? plaintext, long era, byte[]? habitat, long? epoch = null)
    {
        if (plaintext is null)
        {
            throw new EraVaultException("plaintext must be bytes");
        }

        var epochValue = epoch ?? era;
        try
        {
            try
            {
                return _store.Seal(era, plaintext, epochValue, habitat!);
            }
            catch (EraDestroyException ex) when (ex.IsUnknown)
            {
                _store.Create(era);
                return _store.Seal(era, plaintext, epochValue, habitat!);
            }
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault seal failed: {ex.Message}");
        }
    }

    /// <summary>Opens a blob under the custodian-held era key.</summary>
    public byte[] Open(byte[]? blob, long era, byte[]? habitat, long? epoch = null)
    {
        if (blob is null)
        {
            throw new EraVaultException("blob must be bytes");
        }

        var epochValue = epoch ?? era;
        try
        {
            return _store.Open(era, blob, epochValue, habitat!);
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault open failed: {ex.Message}");
        }
    }

    /// <summary>Terminally destroys the custodian-held era key and writes a tombstone.</summary>
    public bool Destroy(long era)
    {
        try
        {
            return _store.Destroy(era);
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault destroy failed: {ex.Message}");
        }
    }

    /// <summary>Returns the era status (<c>alive</c>, <c>destroyed</c>, <c>pending</c> or <c>unknown</c>).</summary>
    public string Status(long era)
    {
        try
        {
            return _store.Status(era);
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault status failed: {ex.Message}");
        }
    }

    /// <summary>Lists eras known to the store index.</summary>
    public long[] Eras()
    {
        try
        {
            return _store.Eras();
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault eras failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Destroys eras outside the retention window. On an incomplete prune the
    /// refusal carries the destroyed eras in <see cref="EraVaultException.Destroyed"/>.
    /// </summary>
    public long[] Prune(long current)
    {
        try
        {
            return _store.Prune(current);
        }
        catch (EraDestroyException ex) when (ex.Kind == EraDestroyErrorKind.PruneIncomplete &&
                                              ex.PruneDetail is not null)
        {
            throw new EraVaultException(
                $"era vault prune failed: {ex.PruneDetail.Message}",
                ex.PruneDetail.Destroyed);
        }
        catch (EraDestroyException ex)
        {
            throw new EraVaultException($"era vault prune failed: {ex.Message}");
        }
    }
}
