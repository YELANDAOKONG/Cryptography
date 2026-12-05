using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateValidator
{
    private const long SupportedCertificateVersion = 1;

    private const KeyUsage SignatureUsages =
        KeyUsage.Signature
        | KeyUsage.Certification
        | KeyUsage.Revocation
        | KeyUsage.Authentication
        | KeyUsage.Commitment;

    public static ValidationResult Validate(
        Certificate certificate,
        DateTimeOffset? validationTime = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        var errors = new List<ValidationError>();
        var effectiveTime = validationTime ?? DateTimeOffset.UtcNow;

        ValidateCertificateFields(certificate, effectiveTime, errors);
        ValidateKeys(certificate, errors);
        ValidateSignatures(certificate, errors);
        ValidateCertificateFingerprint(certificate, errors);

        return new ValidationResult(errors);
    }

    private static void ValidateCertificateFields(
        Certificate certificate,
        DateTimeOffset validationTime,
        ICollection<ValidationError> errors)
    {
        if (certificate.Version != SupportedCertificateVersion)
        {
            AddError(errors, "certificate.version", "The certificate version is not supported.");
        }

        if (certificate.Level < -1)
        {
            AddError(errors, "certificate.level", "The certificate level cannot be less than -1.");
        }

        if (certificate.Serial == Guid.Empty)
        {
            AddError(errors, "certificate.serial", "The certificate serial cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(certificate.Subject))
        {
            AddError(errors, "certificate.subject", "The certificate subject cannot be empty.");
        }

        if (certificate.ValidFrom > certificate.ValidTo)
        {
            AddError(errors, "certificate.validity", "The certificate validity interval is inverted.");
        }
        else if (!certificate.IsValidAt(validationTime))
        {
            AddError(errors, "certificate.validity", "The certificate is not valid at the requested time.");
        }

        if (certificate.Extensions is null || certificate.Data is null)
        {
            AddError(errors, "certificate.metadata", "Certificate metadata collections cannot be null.");
        }
    }

    private static void ValidateKeys(
        Certificate certificate,
        ICollection<ValidationError> errors)
    {
        if (certificate.MasterKey is null || certificate.SubKeys is null)
        {
            AddError(errors, "certificate.keys", "Certificate key collections cannot be null.");
            return;
        }

        if (certificate.MasterKey.Type != AlgorithmType.Signature
            || !certificate.MasterKey.Usage.HasFlag(KeyUsage.Certification))
        {
            AddError(
                errors,
                "certificate.master-key",
                "The master key must be a signature key authorized for certification.");
        }

        var keyIds = new HashSet<Guid>();
        ValidateKey(certificate.MasterKey, "master key", keyIds, errors);
        foreach (var key in certificate.SubKeys)
        {
            ValidateKey(key, "subkey", keyIds, errors);
        }
    }

    private static void ValidateKey(
        KeyMaterial key,
        string keyName,
        ISet<Guid> keyIds,
        ICollection<ValidationError> errors)
    {
        if (key is null)
        {
            AddError(errors, "key.null", $"The certificate contains a null {keyName}.");
            return;
        }

        if (key.KeyId == Guid.Empty || !keyIds.Add(key.KeyId))
        {
            AddError(errors, "key.id", $"The {keyName} identifier is empty or duplicated.");
        }

        if (string.IsNullOrWhiteSpace(key.AlgorithmIdentifier)
            || key.PublicKey is not { Length: > 0 })
        {
            AddError(errors, "key.material", $"The {keyName} algorithm and public key are required.");
            return;
        }

        if (!AlgorithmCatalog.TryGetDescriptor(key.Type, key.AlgorithmIdentifier, out _))
        {
            AddError(errors, "key.algorithm", $"The {keyName} algorithm is not supported.");
        }

        ValidateKeyUsage(key, keyName, errors);

        try
        {
            if (!KeyMaterialTools.HasValidFingerprint(key))
            {
                AddError(errors, "key.fingerprint", $"The {keyName} fingerprint is missing or invalid.");
            }
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            AddError(errors, "key.fingerprint", $"The {keyName} fingerprint algorithm is not supported.");
        }
    }

    private static void ValidateKeyUsage(
        KeyMaterial key,
        string keyName,
        ICollection<ValidationError> errors)
    {
        if (key.Usage == KeyUsage.None)
        {
            AddError(errors, "key.usage", $"The {keyName} must authorize at least one operation.");
        }

        if ((key.Usage & SignatureUsages) != 0 && key.Type != AlgorithmType.Signature)
        {
            AddError(errors, "key.usage", $"The {keyName} has signature usages but is not a signature key.");
        }

        if (key.Usage.HasFlag(KeyUsage.Encryption)
            && key.Type != AlgorithmType.AsymmetricEncryption)
        {
            AddError(errors, "key.usage", $"The {keyName} has encryption usage but is not an encryption key.");
        }

        if (key.Usage.HasFlag(KeyUsage.Exchange) && key.Type != AlgorithmType.Exchange)
        {
            AddError(errors, "key.usage", $"The {keyName} has exchange usage but is not an exchange key.");
        }

        if (key.Usage.HasFlag(KeyUsage.Encapsulation) && key.Type != AlgorithmType.Encapsulation)
        {
            AddError(errors, "key.usage", $"The {keyName} has encapsulation usage but is not an encapsulation key.");
        }
    }

    private static void ValidateSignatures(
        Certificate certificate,
        ICollection<ValidationError> errors)
    {
        if (certificate.Signatures is null)
        {
            AddError(errors, "signature.collection", "The certificate signature collection cannot be null.");
            return;
        }

        var signatureIds = new HashSet<Guid>();
        foreach (var signature in certificate.Signatures)
        {
            if (signature is null)
            {
                AddError(errors, "signature.null", "The certificate contains a null signature.");
                continue;
            }

            if (signature.Id == Guid.Empty || !signatureIds.Add(signature.Id))
            {
                AddError(errors, "signature.id", "A signature identifier is empty or duplicated.");
            }

            if (signature.IssuerCertificateId == Guid.Empty
                || signature.IssuerKeyId == Guid.Empty
                || signature.SignatureData is not { Length: > 0 })
            {
                AddError(errors, "signature.metadata", "A certificate signature is incomplete.");
            }

            if (signature.Type == SignatureType.SubkeyBinding)
            {
                if (certificate.MasterKey is null
                    || certificate.SubKeys is null
                    || signature.IssuerCertificateId != certificate.Serial
                    || signature.IssuerKeyId != certificate.MasterKey.KeyId
                    || signature.IssuerFingerprint is not null
                    || certificate.FindUniqueSubkey(signature.TargetKeyId) is null)
                {
                    AddError(errors, "signature.binding", "A subkey binding must link the master key to one subkey.");
                }
            }
            else if (signature.TargetKeyId is not null || signature.IssuerFingerprint is not { Length: > 0 })
            {
                AddError(errors, "signature.metadata", "A certificate signature has invalid issuer or target metadata.");
            }

            if (!Enum.IsDefined(signature.Type) || !Enum.IsDefined(signature.Algorithm))
            {
                AddError(errors, "signature.algorithm", "A certificate signature uses an undefined value.");
            }

            if (signature.ExpirationTime < signature.CreationTime)
            {
                AddError(errors, "signature.validity", "A signature expiration precedes its creation time.");
            }
        }
    }

    private static void ValidateCertificateFingerprint(
        Certificate certificate,
        ICollection<ValidationError> errors)
    {
        if (certificate.MasterKey is null
            || certificate.SubKeys is null
            || certificate.SubKeys.Any(key => key is null)
            || certificate.Extensions is null
            || certificate.Data is null
            || certificate.Subject is null)
        {
            AddError(errors, "certificate.fingerprint", "The certificate fingerprint cannot be verified.");
            return;
        }

        try
        {
            if (!CertificateFingerprint.IsValid(certificate))
            {
                AddError(errors, "certificate.fingerprint", "The certificate fingerprint is missing or invalid.");
            }
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            AddError(errors, "certificate.fingerprint", "The certificate fingerprint algorithm is not supported.");
        }
    }

    private static void AddError(
        ICollection<ValidationError> errors,
        string code,
        string message) => errors.Add(new ValidationError(code, message));
}
