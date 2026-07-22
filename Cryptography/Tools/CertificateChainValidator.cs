using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateChainValidator
{
    public static ValidationResult Validate(
        CertificateChain chain,
        Certificate trustedRoot,
        IEnumerable<CertificateRevocation>? revocations = null,
        DateTimeOffset? validationTime = null)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(trustedRoot);

        var errors = new List<ValidationError>();
        var effectiveTime = validationTime ?? DateTimeOffset.UtcNow;

        if (chain.Certificates is not { Count: > 0 })
        {
            errors.Add(new ValidationError("chain.empty", "The certificate chain cannot be empty."));
            return new ValidationResult(errors);
        }

        ValidateCertificates(chain.Certificates, effectiveTime, errors);
        ValidateLinks(chain.Certificates, effectiveTime, errors);
        if (chain.Certificates[^1] is { } root)
        {
            ValidateTrustAnchor(root, trustedRoot, errors);
        }
        else
        {
            errors.Add(new ValidationError(
                "chain.trust",
                "The final certificate is not a valid trust anchor."));
        }

        ValidateRevocations(
            chain.Certificates,
            revocations ?? [],
            effectiveTime,
            errors);

        return new ValidationResult(errors);
    }

    private static void ValidateCertificates(
        IReadOnlyList<Certificate> certificates,
        DateTimeOffset validationTime,
        ICollection<ValidationError> errors)
    {
        var serials = new HashSet<Guid>();
        for (var index = 0; index < certificates.Count; index++)
        {
            var certificate = certificates[index];
            if (certificate is null)
            {
                errors.Add(new ValidationError("chain.null", "The certificate chain contains a null entry."));
                continue;
            }

            if (!serials.Add(certificate.Serial))
            {
                errors.Add(new ValidationError("chain.duplicate", "The certificate chain contains a duplicate serial."));
            }

            if (certificate.Level >= 0 && index > certificate.Level)
            {
                errors.Add(new ValidationError(
                    "chain.level",
                    $"Certificate '{certificate.Subject}' exceeds its permitted subordinate depth."));
            }

            var result = CertificateValidator.Validate(certificate, validationTime);
            foreach (var error in result.Errors)
            {
                errors.Add(new ValidationError(
                    $"chain[{index}].{error.Code}",
                    error.Message));
            }
        }
    }

    private static void ValidateLinks(
        IReadOnlyList<Certificate> certificates,
        DateTimeOffset validationTime,
        ICollection<ValidationError> errors)
    {
        for (var index = 0; index < certificates.Count - 1; index++)
        {
            var certificate = certificates[index];
            var issuer = certificates[index + 1];
            if (certificate is null || issuer is null)
            {
                continue;
            }

            var hasValidLink = certificate.Signatures is not null
                               && certificate.Signatures.Any(signature =>
                signature is not null
                &&
                signature.Type == SignatureType.Certification
                && signature.IssuerCertificateId == issuer.Serial
                && CertificateSignatureTools.Verify(
                    certificate,
                    signature,
                    issuer,
                    validationTime));

            if (!hasValidLink)
            {
                errors.Add(new ValidationError(
                    "chain.signature",
                    $"Certificate '{certificate.Subject}' is not validly signed by the next certificate."));
            }
        }
    }

    private static void ValidateTrustAnchor(
        Certificate root,
        Certificate trustedRoot,
        ICollection<ValidationError> errors)
    {
        if (root.MasterKey is null
            || root.SubKeys is null
            || root.Extensions is null
            || root.Data is null
            || trustedRoot.MasterKey is null
            || trustedRoot.SubKeys is null
            || trustedRoot.Extensions is null
            || trustedRoot.Data is null)
        {
            errors.Add(new ValidationError(
                "chain.trust",
                "The final certificate or supplied trust anchor is malformed."));
            return;
        }

        try
        {
            var rootFingerprint = CertificateFingerprint.Compute(root);
            var trustedFingerprint = CertificateFingerprint.Compute(trustedRoot);
            if (!CryptographicOperations.FixedTimeEquals(rootFingerprint, trustedFingerprint))
            {
                errors.Add(new ValidationError(
                    "chain.trust",
                    "The final certificate does not match the supplied trust anchor."));
            }
        }
        catch (Exception exception) when (exception is ArgumentException
                                          or FormatException
                                          or InvalidOperationException
                                          or NotSupportedException)
        {
            errors.Add(new ValidationError(
                "chain.trust",
                "The final certificate or supplied trust anchor is malformed."));
        }
    }

    private static void ValidateRevocations(
        IReadOnlyList<Certificate> certificates,
        IEnumerable<CertificateRevocation> revocations,
        DateTimeOffset validationTime,
        ICollection<ValidationError> errors)
    {
        foreach (var revocation in revocations)
        {
            if (revocation is null)
            {
                errors.Add(new ValidationError(
                    "chain.revocation",
                    "The revocation collection contains a null entry."));
                continue;
            }

            var target = certificates.FirstOrDefault(
                certificate => certificate is not null
                               && certificate.Serial == revocation.CertificateSerial);
            if (target is null)
            {
                continue;
            }

            var revoker = certificates.FirstOrDefault(certificate =>
                certificate is not null
                && certificate.Serial == revocation.RevocationSignature?.IssuerCertificateId);
            if (revoker is null
                || !CertificateRevocationTools.Verify(revocation, revoker, validationTime))
            {
                errors.Add(new ValidationError(
                    "chain.revocation-signature",
                    "A relevant revocation entry has an invalid signature."));
                continue;
            }

            var targetIndex = FindCertificateIndex(certificates, target);
            var directIssuer = targetIndex + 1 < certificates.Count
                ? certificates[targetIndex + 1]
                : null;
            if (revoker.Serial != target.Serial && revoker.Serial != directIssuer?.Serial)
            {
                errors.Add(new ValidationError(
                    "chain.revocation-authority",
                    "A relevant revocation entry was not signed by the certificate or its direct issuer."));
                continue;
            }

            if (target.MasterKey is null)
            {
                continue;
            }

            if (revocation.TargetKeyId is null
                || revocation.TargetKeyId == target.MasterKey.KeyId)
            {
                errors.Add(new ValidationError(
                    "chain.revoked",
                    $"Certificate '{target.Subject}' has been revoked."));
            }
            else if (target.FindKey(revocation.TargetKeyId.Value) is not null)
            {
                errors.Add(new ValidationError(
                    "chain.key-revoked",
                    $"A key in certificate '{target.Subject}' has been revoked."));
            }
            else
            {
                errors.Add(new ValidationError(
                    "chain.revocation-target",
                    "A relevant revocation entry identifies a key that is not in the certificate."));
            }
        }
    }

    private static int FindCertificateIndex(
        IReadOnlyList<Certificate> certificates,
        Certificate target)
    {
        for (var index = 0; index < certificates.Count; index++)
        {
            if (ReferenceEquals(certificates[index], target))
            {
                return index;
            }
        }

        return -1;
    }
}
