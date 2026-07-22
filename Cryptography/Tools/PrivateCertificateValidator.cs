using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class PrivateCertificateValidator
{
    private const int CurrentEnvelopeVersion = 1;

    public static ValidationResult Validate(
        PrivateCertificate privateCertificate,
        Certificate publicCertificate,
        byte[]? password = null,
        bool allowLegacyFormat = false)
    {
        ArgumentNullException.ThrowIfNull(privateCertificate);
        ArgumentNullException.ThrowIfNull(publicCertificate);

        var errors = new List<ValidationError>();
        if (privateCertificate.MasterKey is null
            || privateCertificate.SubKeys is null
            || publicCertificate.MasterKey is null
            || publicCertificate.SubKeys is null)
        {
            errors.Add(new ValidationError(
                "private-certificate.structure",
                "The private or public certificate has incomplete key collections."));
            return new ValidationResult(errors);
        }

        if (!privateCertificate.Matches(publicCertificate))
        {
            errors.Add(new ValidationError(
                "private-certificate.structure",
                "The private certificate does not match the public certificate structure."));
            return new ValidationResult(errors);
        }

        ValidateStorage(
            privateCertificate.MasterKey,
            publicCertificate.MasterKey,
            password,
            allowLegacyFormat,
            errors);
        foreach (var storage in privateCertificate.SubKeys)
        {
            var publicKey = publicCertificate.FindKey(storage.KeyId);
            if (publicKey is not null)
            {
                ValidateStorage(
                    storage,
                    publicKey,
                    password,
                    allowLegacyFormat,
                    errors);
            }
        }

        return new ValidationResult(errors);
    }

    private static void ValidateStorage(
        PrivateKeyStorage storage,
        KeyMaterial publicKey,
        byte[]? password,
        bool allowLegacyFormat,
        ICollection<ValidationError> errors)
    {
        if (storage.KeyData is not { Length: > 0 })
        {
            errors.Add(new ValidationError(
                "private-key.empty",
                $"Private key '{storage.KeyId}' has no key data."));
            return;
        }

        if (storage.IsEncrypted)
        {
            var metadataIsValid = ValidateEncryptedMetadata(
                storage,
                allowLegacyFormat,
                errors);
            if (password is null || !metadataIsValid)
            {
                return;
            }
        }

        byte[]? plaintext = null;
        try
        {
            plaintext = storage.IsEncrypted
                ? KeyWrapper.Decrypt(
                    CloneStorage(storage),
                    password!,
                    allowLegacyFormat)
                : storage.KeyData.ToArray();
            if (!KeyPairValidator.Matches(publicKey, plaintext))
            {
                errors.Add(new ValidationError(
                    "private-key.mismatch",
                    $"Private key '{storage.KeyId}' does not match its public key."));
            }
        }
        catch (Exception exception) when (exception is ArgumentException
                                          or CryptographicException
                                          or NotSupportedException)
        {
            errors.Add(new ValidationError(
                "private-key.decrypt",
                $"Private key '{storage.KeyId}' could not be decrypted or validated."));
        }
        finally
        {
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private static bool ValidateEncryptedMetadata(
        PrivateKeyStorage storage,
        bool allowLegacyFormat,
        ICollection<ValidationError> errors)
    {
        var isValid = true;
        if (storage.FormatVersion is < 0 or > CurrentEnvelopeVersion)
        {
            isValid = false;
            errors.Add(new ValidationError(
                "private-key.version",
                $"Private key '{storage.KeyId}' uses an unsupported envelope version."));
        }
        else if (storage.FormatVersion == 0 && !allowLegacyFormat)
        {
            isValid = false;
            errors.Add(new ValidationError(
                "private-key.legacy",
                $"Private key '{storage.KeyId}' uses a legacy envelope that requires explicit opt-in."));
        }

        if (storage.Salt is not { Length: > 0 }
            || storage.Iv is not { Length: > 0 }
            || (storage.FormatVersion > 0 && storage.Tag is not { Length: > 0 }))
        {
            isValid = false;
            errors.Add(new ValidationError(
                "private-key.metadata",
                $"Encrypted private key '{storage.KeyId}' has incomplete encryption metadata."));
        }

        if (storage.FormatVersion > 0
            && storage.KdfParameters is not { Count: > 0 })
        {
            isValid = false;
            errors.Add(new ValidationError(
                "private-key.kdf",
                $"Encrypted private key '{storage.KeyId}' has no persisted KDF parameters."));
        }

        return isValid;
    }

    private static PrivateKeyStorage CloneStorage(PrivateKeyStorage storage)
    {
        return new PrivateKeyStorage
        {
            KeyId = storage.KeyId,
            LastAccessed = storage.LastAccessed,
            FormatVersion = storage.FormatVersion,
            IsEncrypted = storage.IsEncrypted,
            KeyData = storage.KeyData.ToArray(),
            EncryptionAlgorithm = storage.EncryptionAlgorithm,
            KdfAlgorithm = storage.KdfAlgorithm,
            KdfParameters = new Dictionary<string, long>(
                storage.KdfParameters,
                StringComparer.Ordinal),
            Iv = storage.Iv.ToArray(),
            Salt = storage.Salt.ToArray(),
            Tag = storage.Tag?.ToArray()
        };
    }
}
