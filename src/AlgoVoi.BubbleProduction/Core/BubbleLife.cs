using System.Security.Cryptography;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when a Bubble life-policy or seal primitive refuses its input.</summary>
public sealed class LifeException : Exception
{
    public LifeException(string message) : base(message)
    {
    }
}

/// <summary>
/// AES-256-GCM helpers shared by the frozen Bubble core primitives. The
/// ciphertext layout is <c>ciphertext || tag(16)</c>.
/// </summary>
internal static class AesGcmCore
{
    internal static byte[]? TryEncrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad)
    {
        if (key.Length != 32 || nonce.Length != 12)
        {
            return null;
        }

        try
        {
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            return Bytes.ConcatBytes(ciphertext, tag);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    internal static byte[]? TryDecrypt(byte[] key, byte[] nonce, byte[] ciphertextWithTag, byte[] aad)
    {
        if (key.Length != 32 || nonce.Length != 12 || ciphertextWithTag.Length < 16)
        {
            return null;
        }

        try
        {
            var ciphertextLength = ciphertextWithTag.Length - 16;
            var plaintext = new byte[ciphertextLength];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(
                nonce,
                ciphertextWithTag.AsSpan(0, ciphertextLength),
                ciphertextWithTag.AsSpan(ciphertextLength, 16),
                plaintext,
                aad);
            return plaintext;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}

/// <summary>
/// Bubble life-policy and epoch seal primitives ported from Bubble
/// <c>core/bubble_life</c>. Sealed blobs are <c>nonce(12) || ciphertext || tag(16)</c>
/// with an epoch+habitat AAD and a forward-only HKDF ratchet.
/// </summary>
public static class BubbleLife
{
    /// <summary>HKDF label used by the epoch ratchet.</summary>
    public const string LifeRatchetLabel = "bubble ratchet";

    /// <summary>Key size in bytes.</summary>
    public const int LifeKeyBytes = 32;

    /// <summary>Nonce size in bytes.</summary>
    public const int LifeNonceBytes = 12;

    /// <summary>Authentication tag size in bytes.</summary>
    public const int LifeTagBytes = 16;

    /// <summary>Maximum supported epoch.</summary>
    public const long LifeMaxEpoch = 100_000;

    private static void CheckLifeKey(byte[]? key)
    {
        if (key is null)
        {
            throw new LifeException("Key must be bytes");
        }

        if (key.Length != LifeKeyBytes)
        {
            throw new LifeException($"Key must be {LifeKeyBytes} bytes");
        }
    }

    /// <summary>Advances the key for <paramref name="epoch"/> &gt;= 2.</summary>
    public static byte[] Ratchet(byte[] dek, long epoch)
    {
        CheckLifeKey(dek);
        if (epoch < 2)
        {
            throw new LifeException("epoch must be an integer >= 2 for ratchet");
        }

        if (epoch > LifeMaxEpoch)
        {
            throw new LifeException("epoch exceeds the supported maximum");
        }

        var info = Bytes.ConcatBytes(
            Bytes.Utf8(LifeRatchetLabel),
            Bytes.UInt64BE((ulong)epoch));
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, dek, LifeKeyBytes, salt: null, info: info);
    }

    /// <summary>Returns the epoch key for <paramref name="epoch"/> &gt;= 1.</summary>
    public static byte[] KeyAt(byte[] seed, long epoch)
    {
        CheckLifeKey(seed);
        if (epoch < 1)
        {
            throw new LifeException("epoch must be an integer >= 1 for key_at");
        }

        if (epoch > LifeMaxEpoch)
        {
            throw new LifeException("epoch exceeds the supported maximum");
        }

        var key = (byte[])seed.Clone();
        if (epoch == 1)
        {
            return key;
        }

        for (var e = 2L; e <= epoch; e++)
        {
            key = Ratchet(key, e);
        }

        return key;
    }

    private static byte[] MakeAad(long epoch, byte[]? habitat)
    {
        if (epoch < 1 || epoch > LifeMaxEpoch)
        {
            throw new LifeException("epoch must be an integer in [1, MAX_EPOCH] for AAD");
        }

        if (habitat is null)
        {
            throw new LifeException("habitat must be bytes");
        }

        return Bytes.ConcatBytes(
            Bytes.UInt64BE((ulong)epoch),
            Bytes.UInt32BE((uint)habitat.Length),
            habitat);
    }

    /// <summary>Encrypts plaintext as <c>nonce(12) || ciphertext || tag(16)</c>.</summary>
    public static byte[] Seal(byte[] key, byte[] plaintext, long epoch, byte[] habitat)
    {
        CheckLifeKey(key);
        if (plaintext is null)
        {
            throw new LifeException("plaintext must be bytes");
        }

        var aad = MakeAad(epoch, habitat);
        byte[] nonce;
        try
        {
            nonce = Bytes.RandomBytes(LifeNonceBytes);
        }
        catch (Exception ex)
        {
            throw new LifeException($"random source failed: {ex.Message}");
        }

        var ciphertext = AesGcmCore.TryEncrypt(key, nonce, plaintext, aad)
            ?? throw new LifeException("encryption failed");
        return Bytes.ConcatBytes(nonce, ciphertext);
    }

    /// <summary>Decrypts a seal blob for <paramref name="epoch"/> and <paramref name="habitat"/>.</summary>
    public static byte[] Open(byte[] key, byte[] blob, long epoch, byte[] habitat)
    {
        CheckLifeKey(key);
        if (blob is null)
        {
            throw new LifeException("blob must be bytes");
        }

        if (blob.Length < LifeNonceBytes + LifeTagBytes)
        {
            throw new LifeException("blob is too short");
        }

        var aad = MakeAad(epoch, habitat);
        var nonce = blob.AsSpan(0, LifeNonceBytes).ToArray();
        var ciphertext = blob.AsSpan(LifeNonceBytes).ToArray();
        return AesGcmCore.TryDecrypt(key, nonce, ciphertext, aad)
            ?? throw new LifeException("decryption failed");
    }

    /// <summary>The Python reference's death/dormancy policy.</summary>
    public sealed class LifePolicy
    {
        /// <summary>Policy name: <c>death</c> or <c>dormancy</c>.</summary>
        public string Name { get; set; } = string.Empty;

        /// <summary>Days before a blob is considered stale.</summary>
        public long StaleAfterDays { get; set; }

        /// <summary>Optional days before a blob is considered destroyed.</summary>
        public long? DestroyAfterDays { get; set; }

        /// <summary>Whether past epochs remain readable.</summary>
        public bool RetainsPast { get; set; }
    }

    /// <summary>Validates a policy.</summary>
    public static LifePolicy MakePolicy(LifePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.Name != "death" && policy.Name != "dormancy")
        {
            throw new LifeException("unknown policy");
        }

        if (policy.StaleAfterDays < 0)
        {
            throw new LifeException("stale_after_days must be a non-negative integer");
        }

        if (policy.DestroyAfterDays is { } destroy)
        {
            if (destroy < 0)
            {
                throw new LifeException("destroy_after_days must be a non-negative integer");
            }

            if (destroy < policy.StaleAfterDays)
            {
                throw new LifeException("destroy_after_days must be >= stale_after_days");
            }
        }
        else if (policy.Name == "dormancy")
        {
            throw new LifeException("dormancy requires destroy_after_days");
        }

        if (policy.Name == "death" && policy.RetainsPast)
        {
            throw new LifeException("death policy cannot retain past epochs");
        }

        return new LifePolicy
        {
            Name = policy.Name,
            StaleAfterDays = policy.StaleAfterDays,
            DestroyAfterDays = policy.DestroyAfterDays,
            RetainsPast = policy.RetainsPast,
        };
    }

    /// <summary>Builds a death policy.</summary>
    public static LifePolicy DeathPolicy(long staleAfterDays)
    {
        if (staleAfterDays < 0)
        {
            throw new LifeException("stale_after_days must be a non-negative integer");
        }

        return MakePolicy(new LifePolicy
        {
            Name = "death",
            StaleAfterDays = staleAfterDays,
            DestroyAfterDays = staleAfterDays,
            RetainsPast = false,
        });
    }

    /// <summary>Builds a dormancy policy.</summary>
    public static LifePolicy DormancyPolicy(long staleAfterDays, long destroyAfterDays)
    {
        if (staleAfterDays < 0 || destroyAfterDays < 0)
        {
            throw new LifeException("day counts must be non-negative");
        }

        if (destroyAfterDays < staleAfterDays)
        {
            throw new LifeException("destroy_after_days must be >= stale_after_days");
        }

        return MakePolicy(new LifePolicy
        {
            Name = "dormancy",
            StaleAfterDays = staleAfterDays,
            DestroyAfterDays = destroyAfterDays,
            RetainsPast = true,
        });
    }

    /// <summary>Returns <c>alive</c>, <c>starving</c> or <c>dead</c>.</summary>
    public static string LifeHealth(LifePolicy policy, long daysIdle)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (daysIdle < 0)
        {
            throw new LifeException("days_idle cannot be negative");
        }

        switch (policy.Name)
        {
            case "death":
                return daysIdle <= policy.StaleAfterDays ? "alive" : "dead";
            case "dormancy":
                if (daysIdle <= policy.StaleAfterDays)
                {
                    return "alive";
                }

                if (policy.DestroyAfterDays is not { } destroy)
                {
                    throw new LifeException("dormancy requires destroy_after_days");
                }

                return daysIdle <= destroy ? "starving" : "dead";
            default:
                throw new LifeException("unknown policy");
        }
    }

    /// <summary>Reports whether a blob at <paramref name="blobEpoch"/> remains openable.</summary>
    public static bool LifeOpenable(LifePolicy policy, long blobEpoch, long currentEpoch, long daysIdle)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (blobEpoch < 1 || blobEpoch > LifeMaxEpoch || currentEpoch < 1 || currentEpoch > LifeMaxEpoch)
        {
            throw new LifeException("epoch arguments must be integers in [1, MAX_EPOCH]");
        }

        if (blobEpoch > currentEpoch)
        {
            return false;
        }

        var state = LifeHealth(policy, daysIdle);
        if (state == "dead")
        {
            return false;
        }

        if (policy.Name == "death")
        {
            return blobEpoch == currentEpoch;
        }

        if (policy.Name == "dormancy")
        {
            if (policy.DestroyAfterDays is not { } destroy)
            {
                return false;
            }

            return currentEpoch - blobEpoch <= destroy;
        }

        throw new LifeException("unknown policy");
    }

    /// <summary>Returns the next epoch, refusing past <c>MAX_EPOCH</c>.</summary>
    public static long Advance(long currentEpoch)
    {
        if (currentEpoch < 1)
        {
            throw new LifeException("current_epoch must be a positive integer");
        }

        if (currentEpoch >= LifeMaxEpoch)
        {
            throw new LifeException("current_epoch cannot advance past MAX_EPOCH");
        }

        return currentEpoch + 1;
    }
}
