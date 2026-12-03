using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Nops.Core.Keys;

/// <summary>
/// Master key provider for age (age-encryption.org/v1) keys.
/// Decrypts X25519 and post-quantum hybrid (ML-KEM-768 with X25519) recipients, which is what sops
/// uses to wrap its data key; passphrase and plugin recipients are not supported.
/// </summary>
public class AgeMasterKey : IMasterKeyProvider
{
    /// <summary>
    /// The key type identifier ("age").
    /// </summary>
    public string KeyType => "age";

    /// <summary>
    /// The age private key (Bech32 string starting with "AGE-SECRET-KEY-1..." or "AGE-SECRET-KEY-PQ-1...").
    /// </summary>
    public string PrivateKey { get; }

    /// <summary>
    /// Creates an age master key from a private key.
    /// </summary>
    /// <param name="privateKey">The age private key (Bech32 string starting with "AGE-SECRET-KEY-1..." or "AGE-SECRET-KEY-PQ-1...").</param>
    public AgeMasterKey(string privateKey)
    {
        PrivateKey = privateKey ?? throw new ArgumentNullException(nameof(privateKey));
    }

    /// <summary>
    /// Decrypt the encrypted data key share using age.
    /// Returns null if this key cannot decrypt it: the private key is not valid or the file is
    /// not addressed to it. A malformed or tampered age blob throws <see cref="InvalidDataException"/>.
    /// </summary>
    public Task<byte[]?> DecryptShareAsync(string enc, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(enc))
            return Task.FromResult<byte[]?>(null);

        if (!AgeIdentity.TryParse(PrivateKey, out var parsed))
            return Task.FromResult<byte[]?>(null);

        using var identity = parsed;
        try
        {
            return Task.FromResult<byte[]?>(AgeDecryptor.Decrypt(Encoding.UTF8.GetBytes(enc), identity));
        }
        catch (AgeDecryptor.AgeIdentityMismatchException)
        {
            // The file is not addressed to this identity: let the next key try.
            return Task.FromResult<byte[]?>(null);
        }
    }
}
