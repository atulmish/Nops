using System;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Nops.Core.Keys;

/// <summary>
/// The post-quantum hybrid recipient type (<c>mlkem768x25519</c>): HPKE base mode (RFC 9180) with the
/// MLKEM768-X25519 (X-Wing) KEM, HKDF-SHA256 and ChaCha20-Poly1305. ML-KEM, X25519, SHA-3 and the AEAD come
/// from BouncyCastle. The .NET <c>MLKem</c> and SHA-3 types depend on the platform's native crypto library,
/// so they are not used.
/// </summary>
internal sealed class AgeHybridIdentity : AgeIdentity
{
    private const int MlKemSeedSize = 64;
    private const int MlKemCiphertextSize = 1088;
    private const int X25519Size = 32;
    private const int HashSize = 32;
    private const int NonceSize = 12;

    private static readonly byte[] KeyScheduleContext =
    [
        0x00, // mode_base
        .. LabeledExtract([], "psk_id_hash"u8, []),
        .. LabeledExtract([], "info_hash"u8, "age-encryption.org/mlkem768x25519"u8),
    ];

    private readonly MLKemPrivateKeyParameters _mlKemKey;
    private readonly byte[] _scalar = new byte[X25519Size];
    private readonly byte[] _publicKey = new byte[X25519Size];

    // "HPKE" || KEM 0x647a (MLKEM768-X25519) || KDF 0x0001 (HKDF-SHA256) || AEAD 0x0003 (ChaCha20-Poly1305)
    private static ReadOnlySpan<byte> SuiteId => [0x48, 0x50, 0x4b, 0x45, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03];

    private static ReadOnlySpan<byte> XWingLabel => @"\.//^\"u8;

    public AgeHybridIdentity(byte[] seed)
    {
        var expanded = new byte[MlKemSeedSize + X25519Size];
        byte[]? mlKemSeed = null;
        try
        {
            var shake = new ShakeDigest(256);
            shake.BlockUpdate(seed, 0, seed.Length);
            shake.OutputFinal(expanded, 0, expanded.Length);

            mlKemSeed = expanded[..MlKemSeedSize];
            _mlKemKey = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, mlKemSeed);
            expanded.AsSpan(MlKemSeedSize).CopyTo(_scalar);
            X25519.ScalarMultBase(_scalar, 0, _publicKey, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mlKemSeed);
            CryptographicOperations.ZeroMemory(expanded);
        }
    }

    public override byte[]? Unwrap(AgeDecryptor.Stanza stanza)
    {
        if (stanza.Type != "mlkem768x25519")
            return null;
        if (stanza.Args.Length != 1)
            throw new InvalidDataException("age: malformed mlkem768x25519 recipient stanza.");

        var enc = AgeDecryptor.DecodeRawBase64(stanza.Args[0]);
        if (enc.Length != MlKemCiphertextSize + X25519Size)
            throw new InvalidDataException("age: malformed mlkem768x25519 encapsulated key.");

        var sharedSecret = Decapsulate(enc);
        byte[]? secret = null, key = null;
        try
        {
            secret = LabeledExtract(sharedSecret, "secret"u8, []);
            key = LabeledExpand(secret, "key"u8, HashSize);
            var nonce = LabeledExpand(secret, "base_nonce"u8, NonceSize);

            return AgeDecryptor.OpenFileKey(key, nonce, stanza.Body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // BouncyCastle keeps its own copy of the expanded ML-KEM key, which it offers no way to wipe.
    public override void Dispose() => CryptographicOperations.ZeroMemory(_scalar);

    /// <summary>
    /// MLKEM768-X25519 decapsulation. ML-KEM rejects implicitly: a corrupt or foreign ciphertext yields an
    /// unrelated secret, so it is only detected when the file key fails to authenticate.
    /// </summary>
    private byte[] Decapsulate(byte[] enc)
    {
        // SHA3-256(ML-KEM secret || X25519 secret || X25519 ciphertext || X25519 public key || label)
        var input = new byte[(4 * X25519Size) + XWingLabel.Length];
        try
        {
            var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
            decapsulator.Init(_mlKemKey);
            decapsulator.Decapsulate(enc, 0, MlKemCiphertextSize, input, 0, X25519Size);

            if (!X25519.CalculateAgreement(_scalar, 0, enc, MlKemCiphertextSize, input, X25519Size))
                throw new InvalidDataException("age: mlkem768x25519 share produced a degenerate shared secret.");

            enc.AsSpan(MlKemCiphertextSize).CopyTo(input.AsSpan(2 * X25519Size));
            _publicKey.CopyTo(input.AsSpan(3 * X25519Size));
            XWingLabel.CopyTo(input.AsSpan(4 * X25519Size));

            var sharedSecret = new byte[HashSize];
            var sha3 = new Sha3Digest(256);
            sha3.BlockUpdate(input, 0, input.Length);
            sha3.DoFinal(sharedSecret, 0);
            return sharedSecret;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static byte[] LabeledExtract(byte[] salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> ikm) =>
        HKDF.Extract(HashAlgorithmName.SHA256, [.. "HPKE-v1"u8, .. SuiteId, .. label, .. ikm], salt);

    private static byte[] LabeledExpand(byte[] secret, ReadOnlySpan<byte> label, int length) =>
        HKDF.Expand(HashAlgorithmName.SHA256, secret, length,
            [0, (byte)length, .. "HPKE-v1"u8, .. SuiteId, .. label, .. KeyScheduleContext]);
}
