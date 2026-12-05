using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class PrivateCertificateValidator
{
    public static ValidationResult Validate(
        PrivateCertificate privateCertificate,
        Certificate publicCertificate,
        byte[]? password = null)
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
                    errors);
            }
        }

        return new ValidationResult(errors);
    }

    private static void ValidateStorage(
        PrivateKeyStorage storage,
        KeyMaterial publicKey,
        byte[]? password,
        ICollection<ValidationError> errors)
    {
        if (storage.KeyData is not { Length: > 0 })
        {
            errors.Add(new ValidationError(
                "private-key.empty",
                $"Private key '{storage.KeyId}' has no key data."));
            return;
        }

        if (storage.Encryption is { } encryption)
        {
            if (!encryption.IsComplete)
            {
                errors.Add(new ValidationError(
                    "private-key.metadata",
                    $"Encrypted private key '{storage.KeyId}' has incomplete encryption metadata."));
                return;
            }

            if (password is null)
            {
                return;
            }
        }

        byte[]? plaintext = null;
        try
        {
            plaintext = storage.IsEncrypted
                ? KeyWrapper.DecryptCore(storage, password!)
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
}
