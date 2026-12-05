using Cryptography.Algorithms.Authentication;

namespace Cryptography.Tests.Algorithms.Authentication;

public sealed class AdditionalMacTests
{
    [Fact]
    public void Cmac_MatchesRfc4493()
    {
        var algorithm = new Aes128Cmac();
        var key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        var data = Convert.FromHexString("6bc1bee22e409f96e93d7e117393172a");
        var expected = Convert.FromHexString("070a16b46b4d4144f79bdd9dd04a287c");
        using var stream = new MemoryStream(data);

        Assert.Equal(expected, algorithm.Compute(key, data));
        Assert.Equal(expected[..8], algorithm.Compute(key, stream, 8));
    }

    [Fact]
    public void Gmac_MatchesIndependentAesGcmForAssociatedData()
    {
        var algorithm = new Aes128Gmac();
        var key = new byte[16];
        var nonce = new byte[12];
        var data = new byte[5000];
        var expected = new byte[16];
        using var gcm = new System.Security.Cryptography.AesGcm(key, expected.Length);
        gcm.Encrypt(nonce.AsSpan(), ReadOnlySpan<byte>.Empty, Span<byte>.Empty, expected, data);

        using var stream = new MemoryStream(data);
        Assert.Equal(expected[..12], algorithm.Compute(key, nonce, stream, 12));
        Assert.Equal(Convert.FromHexString("58e2fccefa7e3061367f1d57a4e7455a"),
            algorithm.Compute(key, nonce, Array.Empty<byte>()));
        Assert.Throws<ArgumentOutOfRangeException>(() => algorithm.Compute(key, nonce, data, 8));
    }

    [Fact]
    public void Poly1305_MatchesRfc8439()
    {
        var algorithm = new Poly1305();
        var key = Convert.FromHexString("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        var data = "Cryptographic Forum Research Group"u8.ToArray();

        Assert.Equal(Convert.FromHexString("a8061dc1305136c6c22b8baf0c0127a9"), algorithm.Compute(key, data));
        Assert.Throws<ArgumentException>(() => algorithm.Compute(key[..31], data));
    }
}
