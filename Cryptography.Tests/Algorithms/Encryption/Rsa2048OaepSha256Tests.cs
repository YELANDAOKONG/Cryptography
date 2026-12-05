using System.Security.Cryptography;

using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Rsa2048OaepSha256Tests : RsaOaepTestBase<Rsa2048OaepSha256>
{
    protected override string ExpectedIdentifier => "RSA-2048-OAEP/SHA-256";

    protected override int ExpectedKeySizeBits => 2048;

    [Fact]
    public void Decrypt_OutOfRangeCipherText_ShouldThrowCryptographicException()
    {
        var (_, privateKey) = Algorithm.GenerateKeyPair();
        var cipherText = new byte[Algorithm.KeySizeBits / 8];

        try
        {
            Assert.Throws<CryptographicException>(() => Algorithm.Decrypt(cipherText, privateKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }
}
