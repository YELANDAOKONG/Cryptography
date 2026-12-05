using System.Security.Cryptography;
using Cryptography.Algorithms.Encryption;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Encryption;

public sealed class AdditionalAeadTests
{
    [Fact]
    public void AesCcm_MatchesRfc3610PacketOne()
    {
        var algorithm = new Aes128Ccm(nonceSizeBytes: 13, tagSizeBytes: 8);
        var key = Convert.FromHexString("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
        var nonce = Convert.FromHexString("00000003020100a0a1a2a3a4a5");
        var aad = Convert.FromHexString("0001020304050607");
        var input = Convert.FromHexString("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");

        var result = algorithm.Encrypt(input, key, nonce, aad);

        Assert.Equal(Convert.FromHexString("588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"),
            result.CipherText.Concat(result.Tag));
        Assert.Equal(input, algorithm.Decrypt(result.CipherText, key, nonce, result.Tag, aad));
    }

    [Fact]
    public void AesCcm_With13ByteNonceEnforcesMessageSizeLimit()
    {
        var algorithm = new Aes128Ccm(nonceSizeBytes: 13, tagSizeBytes: 16);
        var key = algorithm.GenerateKey();
        var input = new byte[65_535];
        var result = algorithm.Encrypt(input, key);

        Assert.Equal(input, algorithm.Decrypt(result.CipherText, key, result.Nonce, result.Tag));
        Assert.Throws<ArgumentOutOfRangeException>(() => algorithm.Encrypt(new byte[65_536], key));
        using var inputStream = new MemoryStream(new byte[65_536]);
        using var outputStream = new MemoryStream();
        Assert.Throws<ArgumentOutOfRangeException>(() => algorithm.Encrypt(inputStream, outputStream, key));
        Assert.Equal(0, outputStream.Length);
    }

    [Theory]
    [InlineData("AES-128-GCM-SIV", "0100000000000000", "b5d839330ac7b786578782fff6013b815b287c22493a364c")]
    [InlineData("AES-256-GCM-SIV", "", "07f5f4169bbf55a8400cd47ea6fd400f")]
    public void AesGcmSiv_MatchesRfc8452(string identifier, string plaintext, string expected)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<IAuthenticatedEncryptionAlgorithm>(AlgorithmType.Encryption, identifier);
        var key = new byte[algorithm.KeySizeBytes];
        var nonce = new byte[12];
        key[0] = 1;
        nonce[0] = 3;
        var input = Convert.FromHexString(plaintext);

        var result = algorithm.Encrypt(input, key, nonce);

        Assert.Equal(Convert.FromHexString(expected), result.CipherText.Concat(result.Tag));
        Assert.Equal(input, algorithm.Decrypt(result.CipherText, key, nonce, result.Tag));
    }

    [Fact]
    public void XChaCha20Poly1305_MatchesCfrgVector()
    {
        var algorithm = new XChaCha20Poly1305();
        var key = Convert.FromHexString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        var nonce = Convert.FromHexString("404142434445464748494a4b4c4d4e4f5051525354555657");
        var aad = Convert.FromHexString("50515253c0c1c2c3c4c5c6c7");
        var input = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."u8.ToArray();

        var result = algorithm.Encrypt(input, key, nonce, aad);

        var expected = Convert.FromHexString(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
            "21f9664c97637da9768812f615c68b13b52e");
        Assert.Equal(expected, result.CipherText);
        Assert.Equal(Convert.FromHexString("c0875924c1c7987947deafd8780acf49"), result.Tag);
    }

    [Theory]
    [InlineData("AES-128-CCM")]
    [InlineData("AES-192-CCM")]
    [InlineData("AES-256-CCM")]
    [InlineData("AES-128-CCM-8")]
    [InlineData("AES-128-GCM-SIV")]
    [InlineData("AES-256-GCM-SIV")]
    [InlineData("XCHACHA20-POLY1305")]
    public void Streams_RoundTripAndReleaseNoPlaintextOnFailure(string identifier)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<IAuthenticatedEncryptionAlgorithm>(AlgorithmType.Encryption, identifier);
        var key = algorithm.GenerateKey();
        var aad = new byte[] { 1, 2, 3 };
        var data = RandomNumberGenerator.GetBytes(5003);
        using var plaintext = new MemoryStream(data);
        using var ciphertext = new MemoryStream();
        using var output = new MemoryStream();

        var metadata = algorithm.Encrypt(plaintext, ciphertext, key, associatedData: aad);
        ciphertext.Position = 0;
        algorithm.Decrypt(ciphertext, output, key, metadata.Nonce, metadata.Tag, aad);
        Assert.Equal(data, output.ToArray());

        ciphertext.Position = 0;
        output.SetLength(0);
        metadata.Tag[0] ^= 1;
        Assert.Throws<CryptographicException>(() =>
            algorithm.Decrypt(ciphertext, output, key, metadata.Nonce, metadata.Tag, aad));
        Assert.Equal(0, output.Length);
    }
}
