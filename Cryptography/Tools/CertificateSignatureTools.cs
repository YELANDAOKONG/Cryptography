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
        SignatureType type = SignatureType.Certification,
        DateTimeOffset? creationTime = null,
        DateTimeOffset? expirationTime = null)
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

        if (type is not (SignatureType.Certification or SignatureType.SubkeyBinding))
        {
            throw new ArgumentOutOfRangeException(
                nameof(type),
                type,
                "Certificate signatures must be certification or subkey-binding signatures.");
        }

        var issuerKey = GetIssuerKey(issuerCertificate, issuerKeyId, KeyUsage.Certification);
        if (!KeyPairValidator.Matches(issuerKey, issuerPrivateKey))
        {
            throw new CryptographicException("The issuer private key does not match the certificate public key.");
        }

        CertificateFingerprint.Update(certificate);
        CertificateFingerprint.Update(issuerCertificate);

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
            Type = type,
            IssuerCertificateId = issuerCertificate.Serial,
            IssuerKeyId = issuerKey.KeyId,
            IssuerFingerprint = issuerCertificate.Fingerprint.ToArray(),
            Algorithm = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
                AlgorithmType.Signature,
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
        DateTimeOffset? validationTime = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(issuerCertificate);

        try
        {
            return VerifyCore(certificate, signature, issuerCertificate, validationTime);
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
        if (signature.Type is not (SignatureType.Certification or SignatureType.SubkeyBinding)
            || signature.CreationTime > effectiveTime
            || signature.ExpirationTime < effectiveTime
            || signature.IssuerCertificateId != issuerCertificate.Serial
            || signature.IssuerFingerprint is not { Length: > 0 })
        {
            return false;
        }

        var issuerFingerprint = CertificateFingerprint.Compute(issuerCertificate);
        if (!CryptographicOperations.FixedTimeEquals(
                issuerFingerprint,
                signature.IssuerFingerprint))
        {
            return false;
        }

        var issuerKey = issuerCertificate.FindKey(signature.IssuerKeyId);
        if (issuerKey is null
            || issuerKey.Type != AlgorithmType.Signature
            || !issuerKey.Usage.HasFlag(KeyUsage.Certification))
        {
            return false;
        }

        var expectedAlgorithm = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            AlgorithmType.Signature,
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
