using System.Security.Cryptography;
using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

/// <summary>
/// Provides password-based encryption and decryption for private-key storage.
/// </summary>
public static class KeyWrapper
{
    /// <summary>
    /// Encrypts a private key with a password-derived key and authenticated encryption.
    /// </summary>
    public static void Encrypt(
        PrivateKeyStorage storage,
        byte[] plaintextKey,
        byte[] password,
        EncryptionAlgorithms encryptionAlgorithm = EncryptionAlgorithms.Aes256Gcm,
        DerivationAlgorithms derivationAlgorithm = DerivationAlgorithms.Argon2Id)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(plaintextKey);
        ArgumentNullException.ThrowIfNull(password);

        var derivation = GetPasswordDerivationAlgorithm(derivationAlgorithm);
        var encryption = GetAuthenticatedEncryptionAlgorithm(encryptionAlgorithm);
        var salt = derivation.GenerateSalt();
        var wrappingKey = derivation.DeriveKey(password, salt, encryption.KeySizeBytes);

        try
        {
            var result = encryption.Encrypt(plaintextKey, wrappingKey);

            storage.EncryptionAlgorithm = encryptionAlgorithm;
            storage.KdfAlgorithm = derivationAlgorithm;
            storage.Salt = salt;
            storage.Iv = result.Nonce;
            storage.Tag = result.Tag;
            storage.KeyData = result.CipherText;
            storage.IsEncrypted = true;
            storage.LastAccessed = DateTime.UtcNow;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    /// <summary>
    /// Decrypts one private key using the metadata stored with it.
    /// </summary>
    public static byte[] Decrypt(PrivateKeyStorage storage, byte[] password)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(password);

        var plaintext = DecryptCore(storage, password);
        storage.LastAccessed = DateTime.UtcNow;
        return plaintext;
    }

    /// <summary>
    /// Decrypts all encrypted keys in a private certificate. The certificate is
    /// updated only after every encrypted key has been decrypted successfully.
    /// </summary>
    public static void DecryptAll(PrivateCertificate privateCertificate, byte[] password)
    {
        ArgumentNullException.ThrowIfNull(privateCertificate);
        ArgumentNullException.ThrowIfNull(password);

        byte[]? masterKey = null;
        var subKeys = new byte[]?[privateCertificate.SubKeys.Count];

        try
        {
            if (privateCertificate.MasterKey.IsEncrypted)
            {
                masterKey = DecryptCore(privateCertificate.MasterKey, password);
            }

            for (var index = 0; index < privateCertificate.SubKeys.Count; index++)
            {
                if (privateCertificate.SubKeys[index].IsEncrypted)
                {
                    subKeys[index] = DecryptCore(privateCertificate.SubKeys[index], password);
                }
            }
        }
        catch
        {
            ZeroMemory(masterKey);

            foreach (var subKey in subKeys)
            {
                ZeroMemory(subKey);
            }

            throw;
        }

        if (masterKey is not null)
        {
            privateCertificate.MasterKey = CreateUnencryptedStorage(
                privateCertificate.MasterKey.KeyId,
                masterKey);
        }

        for (var index = 0; index < subKeys.Length; index++)
        {
            if (subKeys[index] is { } subKey)
            {
                privateCertificate.SubKeys[index] = CreateUnencryptedStorage(
                    privateCertificate.SubKeys[index].KeyId,
                    subKey);
            }
        }
    }

    private static byte[] DecryptCore(PrivateKeyStorage storage, byte[] password)
    {
        if (!storage.IsEncrypted)
        {
            return storage.KeyData.ToArray();
        }

        var derivation = GetPasswordDerivationAlgorithm(storage.KdfAlgorithm);
        var encryption = GetEncryptionAlgorithm(storage.EncryptionAlgorithm);
        var wrappingKey = derivation.DeriveKey(password, storage.Salt, encryption.KeySizeBytes);

        try
        {
            return encryption switch
            {
                IAuthenticatedEncryptionAlgorithm authenticated => authenticated.Decrypt(
                    storage.KeyData,
                    wrappingKey,
                    storage.Iv,
                    storage.Tag ?? throw new CryptographicException(
                        "The authentication tag is missing.")),
                ICbcEncryptionAlgorithm cbc => cbc.Decrypt(
                    storage.KeyData,
                    wrappingKey,
                    storage.Iv),
                _ => throw new NotSupportedException(
                    $"Algorithm '{storage.EncryptionAlgorithm}' cannot decrypt stored symmetric keys.")
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    private static IPasswordDerivationAlgorithm GetPasswordDerivationAlgorithm(
        DerivationAlgorithms algorithm)
    {
        var instance = AlgorithmFactory.GetAlgorithm(AlgorithmType.Derivation, algorithm);

        return instance as IPasswordDerivationAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{algorithm}' is not a password derivation algorithm.");
    }

    private static IAuthenticatedEncryptionAlgorithm GetAuthenticatedEncryptionAlgorithm(
        EncryptionAlgorithms algorithm)
    {
        var instance = GetEncryptionAlgorithm(algorithm);

        return instance as IAuthenticatedEncryptionAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{algorithm}' is not authenticated encryption and cannot wrap private keys.");
    }

    private static ISymmetricEncryptionAlgorithm GetEncryptionAlgorithm(
        EncryptionAlgorithms algorithm)
    {
        var instance = AlgorithmFactory.GetAlgorithm(AlgorithmType.Encryption, algorithm);

        return instance as ISymmetricEncryptionAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{algorithm}' is not a symmetric encryption algorithm.");
    }

    private static PrivateKeyStorage CreateUnencryptedStorage(Guid keyId, byte[] keyData)
    {
        return new PrivateKeyStorage
        {
            KeyId = keyId,
            KeyData = keyData,
            IsEncrypted = false,
            LastAccessed = DateTime.UtcNow
        };
    }

    private static void ZeroMemory(byte[]? value)
    {
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}
