using Cryptography.Algorithms.Signature;
using Cryptography.Entities;
using Cryptography.Models;
using Cryptography.Tools;

namespace Cryptography.Tests.Entities;

internal static class CertificateTestData
{
    public static (Certificate Certificate, byte[] PrivateKey) CreateCertificate(
        string subject,
        long level = -1,
        KeyUsage usage = KeyUsage.Certification | KeyUsage.Revocation)
    {
        var algorithm = new Ed25519();
        var (publicKey, privateKey) = algorithm.GenerateKeyPair();
        var certificate = new Certificate
        {
            Subject = subject,
            Level = level,
            ValidFrom = DateTimeOffset.UtcNow.AddMinutes(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            MasterKey = new KeyMaterial
            {
                Type = AlgorithmType.Signature,
                AlgorithmIdentifier = algorithm.Identifier,
                Usage = usage,
                PublicKey = publicKey
            }
        };
        CertificateFingerprint.Update(certificate);
        return (certificate, privateKey);
    }
}
