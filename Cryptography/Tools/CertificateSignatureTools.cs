using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateSignatureTools
{
    public static CertificateSignature Create(
        Certificate certificate,
        Certificate issuerCertificate,
        Guid issuerKeyId,
        byte[] issuerPrivateKey,
        DateTimeOffset? creationTime = null,
        DateTimeOffset? expirationTime = null) =>
        CreateCore(certificate, issuerCertificate, issuerKeyId, issuerPrivateKey, null, creationTime, expirationTime);

    public static CertificateSignature CreateSubkeyBinding(
        Certificate certificate,
        Guid targetKeyId,
        byte[] masterPrivateKey,
        DateTimeOffset? creationTime = null,
        DateTimeOffset? expirationTime = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(certificate.MasterKey);
        return CreateCore(
            certificate, certificate, certificate.MasterKey.KeyId, masterPrivateKey,
            targetKeyId, creationTime, expirationTime);
    }

    private static CertificateSignature CreateCore(
        Certificate certificate,
        Certificate issuerCertificate,
        Guid issuerKeyId,
        byte[] issuerPrivateKey,
        Guid? targetKeyId,
        DateTimeOffset? creationTime,
        DateTimeOffset? expirationTime)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(issuerCertificate);
        ArgumentNullException.ThrowIfNull(issuerPrivateKey);

        if (certificate.Serial == Guid.Empty || issuerCertificate.Serial == Guid.Empty)
        {
            throw new ArgumentException("Certificate serial identifiers cannot be empty.");
        }

        if (issuerCertificate.MasterKey is null || issuerCertificate.SubKeys is null)
        {
            throw new ArgumentException("The issuer certificate has incomplete key collections.", nameof(issuerCertificate));
        }

        if (targetKeyId.HasValue && certificate.FindUniqueSubkey(targetKeyId) is null)
        {
            throw new ArgumentException("The binding must identify one subkey.", nameof(targetKeyId));
        }

        var issuerKey = GetIssuerKey(issuerCertificate, issuerKeyId, KeyUsage.Certification);
        if (!KeyPairValidator.Matches(issuerKey, issuerPrivateKey))
        {
            throw new CryptographicException("The issuer private key does not match the certificate public key.");
        }

        CertificateFingerprint.Update(certificate);
        if (!targetKeyId.HasValue && !ReferenceEquals(certificate, issuerCertificate))
        {
            CertificateFingerprint.Update(issuerCertificate);
        }

        var effectiveCreationTime = creationTime ?? DateTimeOffset.UtcNow;
        if (expirationTime < effectiveCreationTime)
        {
            throw new ArgumentOutOfRangeException(
                nameof(expirationTime),
                "Signature expiration cannot precede its creation time.");
        }

        var algorithm = GetSignatureAlgorithm(issuerKey);
        var signature = new CertificateSignature
        {
            Type = targetKeyId.HasValue ? SignatureType.SubkeyBinding : SignatureType.Certification,
            TargetKeyId = targetKeyId,
            IssuerCertificateId = issuerCertificate.Serial,
            IssuerKeyId = issuerKey.KeyId,
            IssuerFingerprint = targetKeyId.HasValue ? null : issuerCertificate.Fingerprint.ToArray(),
            Algorithm = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
                issuerKey.AlgorithmIdentifier),
            CreationTime = effectiveCreationTime,
            ExpirationTime = expirationTime
        };
        signature.SignatureData = algorithm.Sign(
            CertificateSerializer.GetSigningPayload(certificate, signature),
            issuerPrivateKey);
        return signature;
    }

    public static bool Verify(
        Certificate certificate,
        CertificateSignature signature,
        Certificate issuerCertificate,
        DateTimeOffset? validationTime = null) =>
        VerifySignature(certificate, signature, issuerCertificate, SignatureType.Certification, validationTime);

    public static bool VerifySubkeyBinding(
        Certificate certificate,
        CertificateSignature signature,
        DateTimeOffset? validationTime = null) =>
        VerifySignature(certificate, signature, certificate, SignatureType.SubkeyBinding, validationTime);

    private static bool VerifySignature(
        Certificate certificate,
        CertificateSignature signature,
        Certificate issuerCertificate,
        SignatureType expectedType,
        DateTimeOffset? validationTime)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(issuerCertificate);

        try
        {
            return signature.Type == expectedType && VerifyCore(certificate, signature, issuerCertificate, validationTime);
        }
        catch (Exception exception) when (exception is ArgumentException
                                          or CryptographicException
                                          or FormatException
                                          or InvalidOperationException
                                          or NotSupportedException)
        {
            return false;
        }
    }

    private static bool VerifyCore(
        Certificate certificate,
        CertificateSignature signature,
        Certificate issuerCertificate,
        DateTimeOffset? validationTime)
    {
        if (certificate.MasterKey is null
            || certificate.SubKeys is null
            || certificate.SubKeys.Any(key => key is null)
            || certificate.Extensions is null
            || certificate.Data is null
            || issuerCertificate.MasterKey is null
            || issuerCertificate.SubKeys is null
            || issuerCertificate.SubKeys.Any(key => key is null)
            || issuerCertificate.Extensions is null
            || issuerCertificate.Data is null)
        {
            return false;
        }

        var effectiveTime = validationTime ?? DateTimeOffset.UtcNow;
        if (signature.CreationTime > effectiveTime
            || signature.ExpirationTime < effectiveTime
            || signature.IssuerCertificateId != issuerCertificate.Serial)
        {
            return false;
        }

        KeyMaterial? issuerKey;
        if (signature.Type == SignatureType.SubkeyBinding)
        {
            if (signature.IssuerKeyId != certificate.MasterKey.KeyId
                || signature.IssuerFingerprint is not null
                || certificate.FindUniqueSubkey(signature.TargetKeyId) is null)
            {
                return false;
            }

            issuerKey = certificate.MasterKey;
        }
        else
        {
            if (signature.TargetKeyId is not null
                || signature.IssuerFingerprint is not { Length: > 0 }
                || !CryptographicOperations.FixedTimeEquals(
                    CertificateFingerprint.Compute(issuerCertificate), signature.IssuerFingerprint))
            {
                return false;
            }

            issuerKey = issuerCertificate.FindKey(signature.IssuerKeyId);
        }

        if (issuerKey is null
            || issuerKey.Type != AlgorithmType.Signature
            || !issuerKey.Usage.HasFlag(KeyUsage.Certification))
        {
            return false;
        }

        var expectedAlgorithm = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            issuerKey.AlgorithmIdentifier);
        if (signature.Algorithm != expectedAlgorithm)
        {
            return false;
        }

        var algorithm = GetSignatureAlgorithm(issuerKey);
        return algorithm.Verify(
            CertificateSerializer.GetSigningPayload(certificate, signature),
            signature.SignatureData,
            issuerKey.PublicKey);
    }

    private static KeyMaterial GetIssuerKey(
        Certificate issuerCertificate,
        Guid issuerKeyId,
        KeyUsage requiredUsage)
    {
        var issuerKey = issuerCertificate.FindKey(issuerKeyId)
            ?? throw new ArgumentException(
                "The issuer key does not exist in the issuer certificate.",
                nameof(issuerKeyId));

        if (issuerKey.Type != AlgorithmType.Signature || !issuerKey.Usage.HasFlag(requiredUsage))
        {
            throw new ArgumentException(
                $"The issuer key is not authorized for {requiredUsage}.",
                nameof(issuerKeyId));
        }

        return issuerKey;
    }

    private static ISignatureAlgorithm GetSignatureAlgorithm(KeyMaterial key)
    {
        return key.GetAlgorithm() as ISignatureAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{key.AlgorithmIdentifier}' is not a signature algorithm.");
    }
}
