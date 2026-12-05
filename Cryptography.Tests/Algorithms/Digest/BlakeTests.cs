using Cryptography.Algorithms.Digest;
using Cryptography.Algorithms.Digest.Base;
using Cryptography.Factory;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Digest;

public sealed class BlakeTests
{
    [Theory]
    [InlineData("BLAKE2B-256", "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")]
    [InlineData("BLAKE2B-512", "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")]
    [InlineData("BLAKE2S-256", "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")]
    public void Blake2_MatchesIndependentDigest(string identifier, string expected)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<Blake2AlgorithmBase>(AlgorithmType.Digest, identifier);
        var input = "abc"u8.ToArray();
        using var stream = new MemoryStream(input);

        Assert.Equal(Convert.FromHexString(expected), algorithm.Compute(input));
        Assert.Equal(Convert.FromHexString(expected), algorithm.Compute(stream));
    }

    [Theory]
    [InlineData("BLAKE2B-256", "424c8e718e21468cae9cb370929f36b9b7")]
    [InlineData("BLAKE2S-256", "29cac1c01886a79361a9c9e2fec749d6c0")]
    public void Blake2_CustomParametersMatchIndependentDigest(string identifier, string expected)
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<Blake2AlgorithmBase>(AlgorithmType.Digest, identifier);
        var salt = new byte[algorithm.SaltAndPersonalizationSizeBytes];
        var personalization = new byte[salt.Length];
        "salt"u8.CopyTo(salt);
        "person"u8.CopyTo(personalization);
        using var input = new MemoryStream("abc"u8.ToArray());

        Assert.Equal(Convert.FromHexString(expected),
            algorithm.Compute(input, 17, "key"u8.ToArray(), salt, personalization));
        Assert.Throws<ArgumentOutOfRangeException>(() => algorithm.Compute([], algorithm.MaximumDigestSizeBytes + 1));
    }

    [Fact]
    public void Blake3_MatchesOfficialVectorsInAllModes()
    {
        var hash = new Blake3();
        var keyed = Blake3.WithKey("whats the Elvish word for friend"u8.ToArray());
        var derive = Blake3.WithDerivationContext(
            "BLAKE3 2019-12-27 16:29:52 test vectors context"u8.ToArray());

        Assert.Equal(Convert.FromHexString("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            hash.Compute(Array.Empty<byte>()));
        using var input = new MemoryStream();
        Assert.Equal(Convert.FromHexString(
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a"),
            hash.Compute(input, 64));
        Assert.Equal(Convert.FromHexString("92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"),
            keyed.Compute(Array.Empty<byte>()));
        Assert.Equal(Convert.FromHexString("2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
            derive.Compute(Array.Empty<byte>()));
    }
}
