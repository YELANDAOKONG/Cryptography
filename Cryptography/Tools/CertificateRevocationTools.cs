using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateRevocationTools
{
    public static CertificateSignature CreateSignature(
        CertificateRevocation revocation,
        Certificate revokerCertificate,
        Guid revokerKeyId,
        byte[] revokerPrivateKey,
        DateTimeOffset? creationTime = null)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        ArgumentNullException.ThrowIfNull(revokerCertificate);
        ArgumentNullException.ThrowIfNull(revokerPrivateKey);

        if (revocation.Id == Guid.Empty
            || revocation.CertificateSerial == Guid.Empty
            || revocation.TargetKeyId == Guid.Empty
            || !Enum.IsDefined(revocation.Reason))
        {
            throw new ArgumentException("The revocation metadata is incomplete or invalid.", nameof(revocation));
        }

        if (revokerCertificate.MasterKey is null || revokerCertificate.SubKeys is null)
        {
            throw new ArgumentException("The revoker certificate has incomplete key collections.", nameof(revokerCertificate));
        }

        var revokerKey = revokerCertificate.FindKey(revokerKeyId)
            ?? throw new ArgumentException(
                "The revoker key does not exist in the revoker certificate.",
                nameof(revokerKeyId));
        if (revokerKey.Type != AlgorithmType.Signature
            || !revokerKey.Usage.HasFlag(KeyUsage.Revocation))
        {
            throw new ArgumentException(
                "The revoker key is not authorized for revocation.",
                nameof(revokerKeyId));
        }

        if (!KeyPairValidator.Matches(revokerKey, revokerPrivateKey))
        {
            throw new CryptographicException("The revoker private key does not match the certificate public key.");
        }

        CertificateFingerprint.Update(revokerCertificate);
        var algorithm = revokerKey.GetAlgorithm() as ISignatureAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{revokerKey.AlgorithmIdentifier}' is not a signature algorithm.");
        var signature = new CertificateSignature
        {
            Type = SignatureType.Revocation,
            IssuerCertificateId = revokerCertificate.Serial,
            IssuerKeyId = revokerKey.KeyId,
            IssuerFingerprint = revokerCertificate.Fingerprint.ToArray(),
            Algorithm = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
                AlgorithmType.Signature,
                revokerKey.AlgorithmIdentifier),
            CreationTime = creationTime ?? DateTimeOffset.UtcNow
        };
        revocation.RevocationSignature = signature;
        signature.SignatureData = algorithm.Sign(
            CertificateRevocationSerializer.GetSigningPayload(revocation),
            revokerPrivateKey);
        return signature;
    }

    public static bool Verify(
        CertificateRevocation revocation,
        Certificate revokerCertificate,
        DateTimeOffset? validationTime = null)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        ArgumentNullException.ThrowIfNull(revokerCertificate);

        try
        {
            return VerifyCore(revocation, revokerCertificate, validationTime);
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
        CertificateRevocation revocation,
        Certificate revokerCertificate,
        DateTimeOffset? validationTime)
    {
        if (revokerCertificate.MasterKey is null
            || revokerCertificate.SubKeys is null
            || revokerCertificate.SubKeys.Any(key => key is null)
            || revokerCertificate.Extensions is null
            || revokerCertificate.Data is null)
        {
            return false;
        }

        var signature = revocation.RevocationSignature;
        if (signature is null)
        {
            return false;
        }

        var effectiveTime = validationTime ?? DateTimeOffset.UtcNow;
        if (signature.Type != SignatureType.Revocation
            || revocation.Id == Guid.Empty
            || revocation.CertificateSerial == Guid.Empty
            || revocation.TargetKeyId == Guid.Empty
            || !Enum.IsDefined(revocation.Reason)
            || revocation.RevocationTime > effectiveTime
            || signature.CreationTime > effectiveTime
            || signature.ExpirationTime < effectiveTime
            || signature.IssuerCertificateId != revokerCertificate.Serial
            || signature.IssuerFingerprint is not { Length: > 0 })
        {
            return false;
        }

        var revokerFingerprint = CertificateFingerprint.Compute(revokerCertificate);
        if (!CryptographicOperations.FixedTimeEquals(
                revokerFingerprint,
                signature.IssuerFingerprint))
        {
            return false;
        }

        var revokerKey = revokerCertificate.FindKey(signature.IssuerKeyId);
        if (revokerKey is null
            || revokerKey.Type != AlgorithmType.Signature
            || !revokerKey.Usage.HasFlag(KeyUsage.Revocation))
        {
            return false;
        }

        var expectedAlgorithm = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            AlgorithmType.Signature,
            revokerKey.AlgorithmIdentifier);
        if (signature.Algorithm != expectedAlgorithm)
        {
            return false;
        }

        var algorithm = revokerKey.GetAlgorithm() as ISignatureAlgorithm;
        return algorithm?.Verify(
            CertificateRevocationSerializer.GetSigningPayload(revocation),
            signature.SignatureData,
            revokerKey.PublicKey) == true;
    }
}
