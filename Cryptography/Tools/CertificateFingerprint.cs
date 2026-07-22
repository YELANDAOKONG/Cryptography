using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateFingerprint
{
    public static byte[] Compute(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        var digest = AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Digest,
            certificate.FingerprintAlgorithm) as IDigestAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{certificate.FingerprintAlgorithm}' is not a fixed-length digest algorithm.");
        return digest.Compute(CertificateSerializer.GetUnsignedPayload(certificate));
    }

    public static void Update(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        KeyMaterialTools.UpdateFingerprint(certificate.MasterKey);
        foreach (var key in certificate.SubKeys)
        {
            KeyMaterialTools.UpdateFingerprint(key);
        }

        certificate.Fingerprint = Compute(certificate);
    }

    public static bool IsValid(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        if (certificate.Fingerprint is not { Length: > 0 })
        {
            return false;
        }

        var expected = Compute(certificate);
        return CryptographicOperations.FixedTimeEquals(expected, certificate.Fingerprint);
    }
}
