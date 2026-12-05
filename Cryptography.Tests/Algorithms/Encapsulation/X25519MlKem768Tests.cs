using System.Security.Cryptography;
using Cryptography.Algorithms.Encapsulation;

namespace Cryptography.Tests.Algorithms.Encapsulation;

public sealed class X25519MlKem768Tests
{
    [Fact]
    public void EncapsulationRoundTrip_UsesRfc10024Sizes()
    {
        var algorithm = new X25519MlKem768();
        var (publicKey, privateKey) = algorithm.GenerateKeyPair();
        var (cipherText, secret) = algorithm.Encapsulate(publicKey);

        Assert.Equal(1216, publicKey.Length);
        Assert.Equal(96, privateKey.Length);
        Assert.Equal(1120, cipherText.Length);
        Assert.Equal(64, secret.Length);
        Assert.Equal(secret, algorithm.Decapsulate(cipherText, privateKey));

        cipherText[0] ^= 1;
        Assert.False(secret.SequenceEqual(algorithm.Decapsulate(cipherText, privateKey)));
    }

    [Fact]
    public void BothSides_RejectAnAllZeroX25519Share()
    {
        var algorithm = new X25519MlKem768();
        var (publicKey, privateKey) = algorithm.GenerateKeyPair();
        var (cipherText, _) = algorithm.Encapsulate(publicKey);
        publicKey.AsSpan(^32).Clear();
        cipherText.AsSpan(^32).Clear();

        Assert.Throws<CryptographicException>(() => algorithm.Encapsulate(publicKey));
        Assert.Throws<CryptographicException>(() => algorithm.Decapsulate(cipherText, privateKey));
    }

    [Fact]
    public void Encapsulate_RejectsNonCanonicalMlKemPublicKey()
    {
        var algorithm = new X25519MlKem768();
        var (publicKey, _) = algorithm.GenerateKeyPair();
        publicKey[0] = 0xff;
        publicKey[1] |= 0x0f;

        Assert.Throws<ArgumentException>(() => algorithm.Encapsulate(publicKey));
    }
}
