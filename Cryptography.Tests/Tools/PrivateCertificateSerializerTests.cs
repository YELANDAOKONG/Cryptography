using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class PrivateCertificateSerializerTests
{
    [Fact]
    public void SerializeAndDeserialize_WithPlaintextKey_ShouldRoundTripPlaintextRecord()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid(), KeyData = [1, 2, 3] };
        var certificate = new PrivateCertificate { CertificateId = Guid.NewGuid(), MasterKey = storage };

        var decoded = PrivateCertificateSerializer.Deserialize(PrivateCertificateSerializer.Serialize(certificate));

        Assert.Equal(storage.KeyData, decoded.MasterKey.KeyData);
        Assert.Null(decoded.MasterKey.Encryption);
    }

    [Fact]
    public void Serialize_WithIncompleteEncryptionMetadata_ShouldReject()
    {
        var storage = new PrivateKeyStorage
        {
            KeyId = Guid.NewGuid(),
            KeyData = [1, 2, 3],
            Encryption = new PrivateKeyEncryption
            {
                Algorithm = EncryptionAlgorithms.Aes128Gcm,
                KdfAlgorithm = DerivationAlgorithms.Pbkdf2Sha256,
                KdfParameters = new Dictionary<string, long> { ["iterations"] = 100_000 },
                Salt = [1],
                Nonce = [2],
                Tag = []
            }
        };
        var certificate = new PrivateCertificate { CertificateId = Guid.NewGuid(), MasterKey = storage };

        Assert.Throws<ArgumentException>(() => PrivateCertificateSerializer.Serialize(certificate));
        Assert.Throws<CryptographicException>(() => KeyWrapper.Decrypt(storage, new byte[1]));
    }

    [Fact]
    public void SerializeAndDeserialize_WithEncryptedKey_ShouldRemainDecryptable()
    {
        var (certificate, privateKey) = CertificateTestData.CreateCertificate("subject");
        var password = "private-certificate-password"u8.ToArray();
        var storage = new PrivateKeyStorage { KeyId = certificate.MasterKey.KeyId };

        try
        {
            KeyWrapper.Encrypt(
                storage,
                privateKey,
                password,
                EncryptionAlgorithms.Aes128Gcm,
                DerivationAlgorithms.Pbkdf2Sha256);
            var privateCertificate = new PrivateCertificate
            {
                CertificateId = certificate.Serial,
                MasterKey = storage
            };

            var decoded = PrivateCertificateSerializer.Deserialize(
                PrivateCertificateSerializer.Serialize(privateCertificate));
            var validation = PrivateCertificateValidator.Validate(decoded, certificate, password);
            var decrypted = KeyWrapper.Decrypt(decoded.MasterKey, password);

            try
            {
                Assert.True(validation.IsValid, string.Join(Environment.NewLine, validation.Errors));
                Assert.NotEmpty(Assert.IsType<PrivateKeyEncryption>(decoded.MasterKey.Encryption).KdfParameters);
                Assert.Equal(privateKey, decrypted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(decrypted);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(password);
        }
    }

    [Fact]
    public void Validate_WithWrongPrivateKey_ShouldRejectKeyPair()
    {
        var (certificate, privateKey) = CertificateTestData.CreateCertificate("subject");
        var (_, wrongPrivateKey) = CertificateTestData.CreateCertificate("other");
        var privateCertificate = new PrivateCertificate
        {
            CertificateId = certificate.Serial,
            MasterKey = new PrivateKeyStorage
            {
                KeyId = certificate.MasterKey.KeyId,
                KeyData = wrongPrivateKey
            }
        };

        try
        {
            var result = PrivateCertificateValidator.Validate(privateCertificate, certificate);

            Assert.Contains(result.Errors, error => error.Code == "private-key.mismatch");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(wrongPrivateKey);
        }
    }
}
