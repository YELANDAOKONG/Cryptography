using Cryptography.Algorithms.Encryption;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Encryption;

public sealed class AesCtrAndXtsTests
{
    [Theory]
    [InlineData("AES-128-CTR", "2b7e151628aed2a6abf7158809cf4f3c", "874d6191b620e3261bef6864990db6ce")]
    [InlineData("AES-192-CTR", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "1abc932417521ca24f2b0459fe7e6e0b")]
    [InlineData("AES-256-CTR", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "601ec313775789a5b7a7f504bbf3d228")]
    public void Ctr_MatchesNistSp80038A(string identifier, string hexKey, string expected)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<ICtrEncryptionAlgorithm>(AlgorithmType.Encryption, identifier);
        var key = Convert.FromHexString(hexKey);
        var counter = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        var plaintext = Convert.FromHexString("6bc1bee22e409f96e93d7e117393172a");

        var encrypted = algorithm.Encrypt(plaintext, key, counter);

        Assert.Equal(Convert.FromHexString(expected), encrypted);
        Assert.Equal(plaintext, algorithm.Decrypt(encrypted, key, counter));
    }

    [Fact]
    public void Ctr_StreamWithPartialBlockMatchesByteArray()
    {
        var algorithm = new Aes256Ctr();
        var key = algorithm.GenerateKey();
        var counter = new byte[algorithm.CounterSizeBytes];
        var plaintext = new byte[4103];
        using var input = new MemoryStream(plaintext);
        using var output = new MemoryStream();

        algorithm.Encrypt(input, output, key, counter);

        Assert.Equal(algorithm.Encrypt(plaintext, key, counter), output.ToArray());
        Assert.Empty(algorithm.Decrypt([], key, counter));
    }

    [Theory]
    [InlineData("AES-128-XTS", 16, "d8b96a56ffdfae2b423cbac226c8e58f")]
    [InlineData("AES-128-XTS", 17, "150d3be16d886508c3245dae289a4a2fd8")]
    [InlineData("AES-128-XTS", 33, "d8b96a56ffdfae2b423cbac226c8e58f8fceeddaffa9e006c967abcd319e8698af")]
    [InlineData("AES-256-XTS", 32, "007c7026a28de6955c1df0ad1ae415368b3a474c6a3d65a6aab6a438b73632c1")]
    [InlineData("AES-256-XTS", 31, "7e3c32d30b682ea02d0cf2f353a1eb17007c7026a28de6955c1df0ad1ae415")]
    [InlineData("AES-256-XTS", 33, "007c7026a28de6955c1df0ad1ae41536c50f637f391a28bb9ece52228112430a8b")]
    public void Xts_MatchesOpenSslIncludingCiphertextStealing(string identifier, int length, string expected)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<IXtsEncryptionAlgorithm>(AlgorithmType.Encryption, identifier);
        var key = Enumerable.Range(0, algorithm.KeySizeBytes).Select(value => (byte)value).ToArray();
        var tweak = Enumerable.Range(64, algorithm.TweakSizeBytes).Select(value => (byte)value).ToArray();
        var input = Enumerable.Range(80, length).Select(value => (byte)value).ToArray();

        var ciphertext = algorithm.Encrypt(input, key, tweak);

        Assert.Equal(Convert.FromHexString(expected), ciphertext);
        Assert.Equal(input, algorithm.Decrypt(ciphertext, key, tweak));
        Assert.Throws<ArgumentException>(() => algorithm.Encrypt(input, new byte[key.Length], tweak));
        Assert.Throws<ArgumentOutOfRangeException>(() => algorithm.Encrypt(new byte[15], key, tweak));
    }
}
