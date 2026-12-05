using System.Security.Cryptography;

using Cryptography.Algorithms.Derivation;
using Cryptography.Algorithms.Derivation.Base;
using Cryptography.Core;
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
    private const string AssociatedDataDomain = "CRYPTOGRAPHY-PRIVATE-KEY-AEAD";
    private const int MaximumIterations = 10_000_000;
    private const int MaximumArgon2MemorySizeKiB = 262_144;
    private const int MaximumParallelism = 64;
    private const int MaximumScryptCost = 1_048_576;
    private const int MaximumScryptBlockSize = 32;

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

        if (storage.KeyId == Guid.Empty)
        {
            throw new ArgumentException("The private-key storage must have a key identifier.", nameof(storage));
        }

        if (plaintextKey.Length is 0 or > CanonicalWriter.MaximumByteArrayLength)
        {
            throw new ArgumentException("Private key data must contain between 1 byte and 16 MiB.", nameof(plaintextKey));
        }

        var derivation = GetPasswordDerivationAlgorithm(derivationAlgorithm);
        var encryption = GetAuthenticatedEncryptionAlgorithm(encryptionAlgorithm);
        var kdfParameters = GetKdfParameters(derivation);
        var salt = derivation.GenerateSalt();
        var nonce = encryption.GenerateNonce();
        var associatedData = CreateAssociatedData(
            storage.KeyId, encryptionAlgorithm, derivationAlgorithm, kdfParameters, salt, nonce);
        var wrappingKey = derivation.DeriveKey(password, salt, encryption.KeySizeBytes);

        try
        {
            var result = encryption.Encrypt(plaintextKey, wrappingKey, nonce, associatedData);
            var previousPlaintext = storage.IsEncrypted ? null : storage.KeyData;

            var metadata = new PrivateKeyEncryption
            {
                Algorithm = encryptionAlgorithm,
                KdfAlgorithm = derivationAlgorithm,
                KdfParameters = kdfParameters,
                Salt = salt,
                Nonce = result.Nonce,
                Tag = result.Tag
            };
            storage.KeyData = result.CipherText;
            storage.Encryption = metadata;
            storage.LastAccessed = DateTimeOffset.UtcNow;

            if (previousPlaintext is not null
                && !ReferenceEquals(previousPlaintext, plaintextKey))
            {
                CryptographicOperations.ZeroMemory(previousPlaintext);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    /// <summary>
    /// Authenticates and decrypts an encrypted private-key record.
    /// </summary>
    public static byte[] Decrypt(
        PrivateKeyStorage storage,
        byte[] password)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(password);

        var plaintext = DecryptCore(storage, password);
        storage.LastAccessed = DateTimeOffset.UtcNow;
        return plaintext;
    }

    /// <summary>
    /// Decrypts all encrypted keys in a private certificate. The certificate is
    /// updated only after every encrypted key has been decrypted successfully.
    /// </summary>
    public static void DecryptAll(
        PrivateCertificate privateCertificate,
        byte[] password)
    {
        ArgumentNullException.ThrowIfNull(privateCertificate);
        ArgumentNullException.ThrowIfNull(password);

        byte[]? masterKey = null;
        var subKeys = new byte[]?[privateCertificate.SubKeys.Count];

        try
        {
            if (privateCertificate.MasterKey.IsEncrypted)
            {
                masterKey = DecryptCore(
                    privateCertificate.MasterKey,
                    password);
            }

            for (var index = 0; index < privateCertificate.SubKeys.Count; index++)
            {
                if (privateCertificate.SubKeys[index].IsEncrypted)
                {
                    subKeys[index] = DecryptCore(
                        privateCertificate.SubKeys[index],
                        password);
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

    internal static byte[] DecryptCore(PrivateKeyStorage storage, byte[] password)
    {
        if (storage.KeyData is not { Length: > 0 } || storage.Encryption is not { IsComplete: true } metadata)
        {
            throw new CryptographicException("Expected an encrypted private key with complete metadata.");
        }

        var encryption = GetAuthenticatedEncryptionAlgorithm(metadata.Algorithm);
        var derivation = GetPasswordDerivationAlgorithm(metadata.KdfAlgorithm, metadata.KdfParameters);
        var associatedData = CreateAssociatedData(
            storage.KeyId, metadata.Algorithm, metadata.KdfAlgorithm,
            metadata.KdfParameters, metadata.Salt, metadata.Nonce);
        var wrappingKey = derivation.DeriveKey(password, metadata.Salt, encryption.KeySizeBytes);
        try
        {
            return encryption.Decrypt(
                storage.KeyData, wrappingKey, metadata.Nonce, metadata.Tag, associatedData);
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

    private static IPasswordDerivationAlgorithm GetPasswordDerivationAlgorithm(
        DerivationAlgorithms algorithm,
        IReadOnlyDictionary<string, long> parameters)
    {
        return algorithm switch
        {
            DerivationAlgorithms.Argon2Id => new Argon2Id(
                GetIntParameter(
                    parameters,
                    PasswordDerivationParameterNames.Iterations,
                    1,
                    100),
                GetIntParameter(
                    parameters,
                    PasswordDerivationParameterNames.MemorySizeKiB,
                    8,
                    MaximumArgon2MemorySizeKiB),
                GetIntParameter(
                    parameters,
                    PasswordDerivationParameterNames.Parallelism,
                    1,
                    MaximumParallelism)),
            DerivationAlgorithms.Scrypt => new Scrypt(
                GetIntParameter(
                    parameters,
                    PasswordDerivationParameterNames.Cost,
                    2,
                    MaximumScryptCost),
                GetIntParameter(
                    parameters,
                    PasswordDerivationParameterNames.BlockSize,
                    1,
                    MaximumScryptBlockSize),
                GetIntParameter(
                    parameters,
                    PasswordDerivationParameterNames.Parallelism,
                    1,
                    MaximumParallelism)),
            DerivationAlgorithms.Pbkdf2Sha256 => new Pbkdf2Sha256(
                GetIterationParameter(parameters)),
            DerivationAlgorithms.Pbkdf2Sha384 => new Pbkdf2Sha384(
                GetIterationParameter(parameters)),
            DerivationAlgorithms.Pbkdf2Sha512 => new Pbkdf2Sha512(
                GetIterationParameter(parameters)),
            DerivationAlgorithms.Pbkdf2Sha3256 => new Pbkdf2Sha3256(
                GetIterationParameter(parameters)),
            DerivationAlgorithms.Pbkdf2Sha3384 => new Pbkdf2Sha3384(
                GetIterationParameter(parameters)),
            DerivationAlgorithms.Pbkdf2Sha3512 => new Pbkdf2Sha3512(
                GetIterationParameter(parameters)),
            _ => throw new NotSupportedException(
                $"Algorithm '{algorithm}' is not a supported password derivation algorithm.")
        };
    }

    private static IAuthenticatedEncryptionAlgorithm GetAuthenticatedEncryptionAlgorithm(
        EncryptionAlgorithms algorithm)
    {
        var instance = AlgorithmFactory.GetAlgorithm(AlgorithmType.Encryption, algorithm);

        return instance as IAuthenticatedEncryptionAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{algorithm}' is not authenticated encryption and cannot wrap private keys.");
    }

    private static PrivateKeyStorage CreateUnencryptedStorage(Guid keyId, byte[] keyData)
    {
        return new PrivateKeyStorage
        {
            KeyId = keyId,
            KeyData = keyData,
            LastAccessed = DateTimeOffset.UtcNow
        };
    }

    private static Dictionary<string, long> GetKdfParameters(
        IPasswordDerivationAlgorithm derivation)
    {
        return derivation switch
        {
            Argon2Id argon2 => new Dictionary<string, long>(StringComparer.Ordinal)
            {
                [PasswordDerivationParameterNames.Iterations] = argon2.Iterations,
                [PasswordDerivationParameterNames.MemorySizeKiB] = argon2.MemorySizeKiB,
                [PasswordDerivationParameterNames.Parallelism] = argon2.Parallelism
            },
            Scrypt scrypt => new Dictionary<string, long>(StringComparer.Ordinal)
            {
                [PasswordDerivationParameterNames.Cost] = scrypt.Cost,
                [PasswordDerivationParameterNames.BlockSize] = scrypt.BlockSize,
                [PasswordDerivationParameterNames.Parallelism] = scrypt.Parallelism
            },
            Pbkdf2Base pbkdf2 => new Dictionary<string, long>(StringComparer.Ordinal)
            {
                [PasswordDerivationParameterNames.Iterations] = pbkdf2.Iterations
            },
            _ => throw new NotSupportedException(
                $"Algorithm '{derivation.Identifier}' cannot export its KDF parameters.")
        };
    }

    private static int GetIntParameter(
        IReadOnlyDictionary<string, long> parameters,
        string name,
        int minimum,
        int maximum)
    {
        if (!parameters.TryGetValue(name, out var value)
            || value < minimum
            || value > maximum)
        {
            throw new CryptographicException($"The KDF parameter '{name}' is missing or invalid.");
        }

        return (int)value;
    }

    private static int GetIterationParameter(IReadOnlyDictionary<string, long> parameters) =>
        GetIntParameter(
            parameters,
            PasswordDerivationParameterNames.Iterations,
            1,
            MaximumIterations);

    private static byte[] CreateAssociatedData(
        Guid keyId,
        EncryptionAlgorithms encryptionAlgorithm,
        DerivationAlgorithms derivationAlgorithm,
        IReadOnlyDictionary<string, long> kdfParameters,
        byte[] salt,
        byte[] nonce)
    {
        var writer = new CanonicalWriter();
        writer.WriteString(AssociatedDataDomain);
        writer.WriteGuid(keyId);
        writer.WriteInt32((int)encryptionAlgorithm);
        writer.WriteInt32((int)derivationAlgorithm);
        writer.WriteBytes(salt);
        writer.WriteBytes(nonce);
        writer.WriteDictionary(kdfParameters, PrivateKeyEncryption.MaximumParameterCount, writer.WriteInt64);

        return writer.ToArray();
    }

    private static void ZeroMemory(byte[]? value)
    {
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}
