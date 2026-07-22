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
    private const int CurrentFormatVersion = 1;
    private const string AssociatedDataDomain = "CRYPTOGRAPHY-PRIVATE-KEY";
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

        if (plaintextKey.Length == 0)
        {
            throw new ArgumentException("Private key data cannot be empty.", nameof(plaintextKey));
        }

        var derivation = GetPasswordDerivationAlgorithm(derivationAlgorithm);
        var encryption = GetAuthenticatedEncryptionAlgorithm(encryptionAlgorithm);
        var kdfParameters = GetKdfParameters(derivation);
        var salt = derivation.GenerateSalt();
        var nonce = encryption.GenerateNonce();
        var wrappingKey = derivation.DeriveKey(password, salt, encryption.KeySizeBytes);
        var associatedData = CreateAssociatedData(
            storage.KeyId,
            CurrentFormatVersion,
            encryptionAlgorithm,
            derivationAlgorithm,
            kdfParameters,
            salt,
            nonce);

        try
        {
            var result = encryption.Encrypt(plaintextKey, wrappingKey, nonce, associatedData);
            var previousPlaintext = storage.IsEncrypted ? null : storage.KeyData;

            storage.FormatVersion = CurrentFormatVersion;
            storage.EncryptionAlgorithm = encryptionAlgorithm;
            storage.KdfAlgorithm = derivationAlgorithm;
            storage.KdfParameters = kdfParameters;
            storage.Salt = salt;
            storage.Iv = result.Nonce;
            storage.Tag = result.Tag;
            storage.KeyData = result.CipherText;
            storage.IsEncrypted = true;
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
    /// Decrypts one private key using the metadata stored with it.
    /// </summary>
    public static byte[] Decrypt(
        PrivateKeyStorage storage,
        byte[] password,
        bool allowLegacyFormat = false)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(password);

        var plaintext = DecryptCore(storage, password, allowLegacyFormat);
        storage.LastAccessed = DateTimeOffset.UtcNow;
        return plaintext;
    }

    /// <summary>
    /// Decrypts all encrypted keys in a private certificate. The certificate is
    /// updated only after every encrypted key has been decrypted successfully.
    /// </summary>
    public static void DecryptAll(
        PrivateCertificate privateCertificate,
        byte[] password,
        bool allowLegacyFormat = false)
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
                    password,
                    allowLegacyFormat);
            }

            for (var index = 0; index < privateCertificate.SubKeys.Count; index++)
            {
                if (privateCertificate.SubKeys[index].IsEncrypted)
                {
                    subKeys[index] = DecryptCore(
                        privateCertificate.SubKeys[index],
                        password,
                        allowLegacyFormat);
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

    private static byte[] DecryptCore(
        PrivateKeyStorage storage,
        byte[] password,
        bool allowLegacyFormat)
    {
        if (storage.KeyData is null)
        {
            throw new CryptographicException("The private-key data is missing.");
        }

        if (!storage.IsEncrypted)
        {
            return storage.KeyData.ToArray();
        }

        if (storage.FormatVersion is < 0 or > CurrentFormatVersion)
        {
            throw new CryptographicException("The private-key envelope version is not supported.");
        }

        if (storage.FormatVersion == 0 && !allowLegacyFormat)
        {
            throw new CryptographicException(
                "Legacy private-key envelopes require explicit opt-in because their metadata is not authenticated.");
        }

        if (storage.Salt is not { Length: > 0 }
            || storage.Iv is not { Length: > 0 }
            || (storage.FormatVersion > 0 && storage.KdfParameters is not { Count: > 0 }))
        {
            throw new CryptographicException("The private-key encryption metadata is incomplete.");
        }

        var derivation = GetPasswordDerivationAlgorithm(
            storage.KdfAlgorithm,
            storage.FormatVersion == 0 ? null : storage.KdfParameters);
        var encryption = GetEncryptionAlgorithm(storage.EncryptionAlgorithm);
        if (storage.FormatVersion > 0
            && encryption is not IAuthenticatedEncryptionAlgorithm)
        {
            throw new CryptographicException(
                "Authenticated private-key envelopes cannot use unauthenticated encryption.");
        }

        var wrappingKey = derivation.DeriveKey(password, storage.Salt, encryption.KeySizeBytes);
        var associatedData = storage.FormatVersion == 0
            ? null
            : CreateAssociatedData(
                storage.KeyId,
                storage.FormatVersion,
                storage.EncryptionAlgorithm,
                storage.KdfAlgorithm,
                storage.KdfParameters,
                storage.Salt,
                storage.Iv);

        try
        {
            return encryption switch
            {
                IAuthenticatedEncryptionAlgorithm authenticated => authenticated.Decrypt(
                    storage.KeyData,
                    wrappingKey,
                    storage.Iv,
                    storage.Tag ?? throw new CryptographicException(
                        "The authentication tag is missing."),
                    associatedData),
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

    private static IPasswordDerivationAlgorithm GetPasswordDerivationAlgorithm(
        DerivationAlgorithms algorithm,
        IReadOnlyDictionary<string, long>? parameters)
    {
        if (parameters is null || parameters.Count == 0)
        {
            return GetPasswordDerivationAlgorithm(algorithm);
        }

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
        int formatVersion,
        EncryptionAlgorithms encryptionAlgorithm,
        DerivationAlgorithms derivationAlgorithm,
        IReadOnlyDictionary<string, long> kdfParameters,
        byte[] salt,
        byte[] nonce)
    {
        var writer = new CanonicalWriter();
        writer.WriteString(AssociatedDataDomain);
        writer.WriteInt32(formatVersion);
        writer.WriteGuid(keyId);
        writer.WriteInt32((int)encryptionAlgorithm);
        writer.WriteInt32((int)derivationAlgorithm);
        writer.WriteBytes(salt);
        writer.WriteBytes(nonce);
        writer.WriteInt32(kdfParameters.Count);
        foreach (var (name, value) in kdfParameters.OrderBy(
                     parameter => parameter.Key,
                     StringComparer.Ordinal))
        {
            writer.WriteString(name);
            writer.WriteInt64(value);
        }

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
