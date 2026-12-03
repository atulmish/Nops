using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Nops.Core.Keys;

/// <summary>
/// An age private key, which unwraps the file key from the recipient stanzas addressed to it.
/// Disposing it wipes the key material it holds.
/// </summary>
internal abstract class AgeIdentity : IDisposable
{
    private const int SecretSize = 32;

    /// <summary>
    /// Parse an <c>AGE-SECRET-KEY-1...</c> (X25519) or <c>AGE-SECRET-KEY-PQ-1...</c> (hybrid) string.
    /// </summary>
    public static bool TryParse(string text, [NotNullWhen(true)] out AgeIdentity? identity)
    {
        identity = null;
        var s = text.Trim();
        if (s != s.ToUpperInvariant())
            return false;
        if (!AgeBech32.TryDecode(s, out var hrp, out var secret))
            return false;

        try
        {
            if (secret.Length == SecretSize)
            {
                identity = hrp switch
                {
                    "age-secret-key-" => new AgeX25519Identity(secret),
                    "age-secret-key-pq-" => new AgeHybridIdentity(secret),
                    _ => null,
                };
            }

            return identity != null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>
    /// Returns the file key, or null when the stanza is not addressed to this identity.
    /// Throws <see cref="InvalidDataException"/> when the stanza has this identity's type but is malformed.
    /// </summary>
    public abstract byte[]? Unwrap(AgeDecryptor.Stanza stanza);

    public abstract void Dispose();
}

/// <summary>The X25519 recipient type.</summary>
internal sealed class AgeX25519Identity : AgeIdentity
{
    private readonly byte[] _scalar;
    private readonly byte[] _publicKey = new byte[32];

    public AgeX25519Identity(byte[] scalar)
    {
        _scalar = [.. scalar];
        X25519.ScalarMultBase(_scalar, 0, _publicKey, 0);
    }

    public override byte[]? Unwrap(AgeDecryptor.Stanza stanza)
    {
        if (stanza.Type != "X25519")
            return null;
        if (stanza.Args.Length != 1)
            throw new InvalidDataException("age: malformed X25519 recipient stanza.");

        var share = AgeDecryptor.DecodeRawBase64(stanza.Args[0]);
        if (share.Length != 32)
            throw new InvalidDataException("age: malformed X25519 share.");

        var shared = new byte[32];
        if (!X25519.CalculateAgreement(_scalar, 0, share, 0, shared, 0))
            throw new InvalidDataException("age: X25519 share produced a degenerate shared secret.");

        var salt = new byte[64];
        share.CopyTo(salt, 0);
        _publicKey.CopyTo(salt, 32);
        var wrapKey = AgeDecryptor.Hkdf(shared, salt, "age-encryption.org/v1/X25519"u8);
        CryptographicOperations.ZeroMemory(shared);

        try
        {
            return AgeDecryptor.OpenFileKey(wrapKey, new byte[12], stanza.Body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
        }
    }

    public override void Dispose() => CryptographicOperations.ZeroMemory(_scalar);
}
