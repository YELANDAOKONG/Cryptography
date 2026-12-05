using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Authentication.Base;

/// <summary>Computes AES-GMAC tags. Each nonce must be unique for its key.</summary>
public abstract class GmacAlgorithmBase : INonceAuthenticationAlgorithm
{
    protected GmacAlgorithmBase(string identifier, int keySizeBytes)
    {
        Identifier = identifier;
        KeySizeBytes = keySizeBytes;
    }

    public string Identifier { get; }
    public int KeySizeBytes { get; }
    public int NonceSizeBytes => 12;
    public int TagSizeBytes => 16;

    public byte[] Compute(byte[] key, byte[] nonce, byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var length = outputLength ?? TagSizeBytes;
        var mac = CreateMac(key, nonce, length);
        mac.BlockUpdate(data);
        return MacOperations.Finish(mac, length);
    }

    public byte[] Compute(byte[] key, byte[] nonce, Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        var length = outputLength ?? TagSizeBytes;
        return MacOperations.Finish(CreateMac(key, nonce, length), inputStream, length);
    }

    private GMac CreateMac(byte[] key, byte[] nonce, int outputLength)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(nonce);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException("The key length does not match this algorithm.", nameof(key));
        }

        if (nonce.Length != NonceSizeBytes)
        {
            throw new ArgumentException("The nonce must be 12 bytes.", nameof(nonce));
        }

        if (outputLength is < 12 or > 16)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength));
        }

        var mac = new GMac(new GcmBlockCipher(AesUtilities.CreateEngine()), outputLength * 8);
        mac.Init(new ParametersWithIV(new KeyParameter(key), nonce));
        return mac;
    }
}
