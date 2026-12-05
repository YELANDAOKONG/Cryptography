using Cryptography.Algorithms.Exchange;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Exchange;

public sealed class FfdheTests
{
    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    [InlineData(6144)]
    [InlineData(8192)]
    public void DeriveSharedSecret_MatchesForBothKeyPairs(int groupBits)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<IExchangeAlgorithm>(AlgorithmType.Exchange, $"FFDHE-{groupBits}");
        var alice = algorithm.GenerateKeyPair();
        var bob = algorithm.GenerateKeyPair();

        var secret = algorithm.DeriveSharedSecret(alice.PrivateKey, bob.PublicKey);

        Assert.Equal(groupBits / 8, secret.Length);
        Assert.Equal(secret, algorithm.DeriveSharedSecret(bob.PrivateKey, alice.PublicKey));
    }

    [Fact]
    public void DeriveSharedSecret_RejectsAnotherGroup()
    {
        var algorithm = new Ffdhe2048();
        var (_, privateKey) = algorithm.GenerateKeyPair();
        var (otherPublicKey, _) = new Ffdhe3072().GenerateKeyPair();

        Assert.Throws<ArgumentException>(() => algorithm.DeriveSharedSecret(privateKey, otherPublicKey));
    }
}
