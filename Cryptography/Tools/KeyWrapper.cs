using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

/// <summary>
/// Provides password-based encryption and decryption for PrivateKeyStorage entities.
/// Uses the KDF and encryption algorithm metadata stored in the storage object.
/// </summary>
public static class KeyWrapper
{
    private const int DefaultSaltLength = 32;

    /// <summary>
    /// Encrypts a plaintext private key and populates the storage metadata
    /// (salt, IV, tag, algorithm selection). The storage's IsEncrypted flag
    /// is set to true and KeyData is replaced with the ciphertext.
    /// </summary>
    public static void Encrypt(
        PrivateKeyStorage storage,
        byte[] plaintextKey,
        byte[] password,
        EncryptionAlgorithms encryptionAlgo = EncryptionAlgorithms.Aes256Gcm,
        DerivationAlgorithms kdfAlgo = DerivationAlgorithms.Argon2Id)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(plaintextKey);
        ArgumentNullException.ThrowIfNull(password);

        var kdf = (IDerivationAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Derivation, kdfAlgo);
        var cipher = (IEncryptionAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Encryption, encryptionAlgo);

        var salt = kdf.GenerateSalt(DefaultSaltLength);
        var keySize = GetKeySizeInBytes(encryptionAlgo);
        var wrappingKey = kdf.DeriveKey(password, salt, keySize);

        var (cipherText, tag, iv) = cipher.Encrypt(plaintextKey, wrappingKey);

        storage.IsEncrypted = true;
        storage.EncryptionAlgorithm = encryptionAlgo;
        storage.KdfAlgorithm = kdfAlgo;
        storage.Salt = salt;
        storage.Iv = iv ?? [];
        storage.Tag = tag;
        storage.KeyData = cipherText;
        storage.LastAccessed = DateTime.UtcNow;
    }

    /// <summary>
    /// Decrypts the KeyData in the storage using the password and stored metadata.
    /// Returns the plaintext private key bytes.
    /// </summary>
    public static byte[] Decrypt(PrivateKeyStorage storage, byte[] password)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(password);

        if (!storage.IsEncrypted)
            return storage.KeyData;

        var kdf = (IDerivationAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Derivation, storage.KdfAlgorithm);
        var cipher = (IEncryptionAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Encryption, storage.EncryptionAlgorithm);

        var keySize = GetKeySizeInBytes(storage.EncryptionAlgorithm);
        var wrappingKey = kdf.DeriveKey(password, storage.Salt, keySize);

        var plaintext = cipher.Decrypt(storage.KeyData, wrappingKey, storage.Iv, storage.Tag);
        storage.LastAccessed = DateTime.UtcNow;
        return plaintext;
    }

    /// <summary>
    /// Decrypts all private keys in a PrivateCertificate in place.
    /// </summary>
    public static void DecryptAll(PrivateCertificate priv, byte[] password)
    {
        ArgumentNullException.ThrowIfNull(priv);

        priv.MasterKey = new PrivateKeyStorage
        {
            KeyId = priv.MasterKey.KeyId,
            KeyData = Decrypt(priv.MasterKey, password),
            IsEncrypted = false
        };

        for (var i = 0; i < priv.SubKeys.Count; i++)
        {
            if (priv.SubKeys[i].IsEncrypted)
            {
                priv.SubKeys[i] = new PrivateKeyStorage
                {
                    KeyId = priv.SubKeys[i].KeyId,
                    KeyData = Decrypt(priv.SubKeys[i], password),
                    IsEncrypted = false
                };
            }
        }
    }

    private static int GetKeySizeInBytes(EncryptionAlgorithms algo)
    {
        return algo switch
        {
            EncryptionAlgorithms.Aes128Cbc or EncryptionAlgorithms.Aes128Gcm => 16,
            EncryptionAlgorithms.Aes192Cbc or EncryptionAlgorithms.Aes192Gcm => 24,
            EncryptionAlgorithms.Aes256Cbc or EncryptionAlgorithms.Aes256Gcm => 32,
            EncryptionAlgorithms.Twofish128Cbc or EncryptionAlgorithms.Twofish128Gcm => 16,
            EncryptionAlgorithms.Twofish192Cbc or EncryptionAlgorithms.Twofish192Gcm => 24,
            EncryptionAlgorithms.Twofish256Cbc or EncryptionAlgorithms.Twofish256Gcm => 32,
            EncryptionAlgorithms.Threefish256Cbc => 32,
            EncryptionAlgorithms.Threefish512Cbc => 64,
            EncryptionAlgorithms.Threefish1024Cbc => 128,
            EncryptionAlgorithms.ChaCha20Poly1305 => 32,
            _ => 32
        };
    }
}