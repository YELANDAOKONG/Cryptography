using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Authentication.Base;

public abstract class FixedKeyMacAlgorithmBase : IAuthenticationAlgorithm
{
    private readonly int _minimumTagSizeBytes;
    private readonly Func<IMac> _createMac;

    protected FixedKeyMacAlgorithmBase(
        string identifier, int keySizeBytes, int minimumTagSizeBytes, Func<IMac> createMac)
    {
        Identifier = identifier;
        KeySizeBytes = keySizeBytes;
        _minimumTagSizeBytes = minimumTagSizeBytes;
        _createMac = createMac;
    }

    public string Identifier { get; }
    public int KeySizeBytes { get; }
    public int TagSizeBytes => 16;

    public byte[] Compute(byte[] key, byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var length = outputLength ?? TagSizeBytes;
        var mac = CreateMac(key, length);
        mac.BlockUpdate(data);
        return MacOperations.Finish(mac, length);
    }

    public byte[] Compute(byte[] key, Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        var length = outputLength ?? TagSizeBytes;
        return MacOperations.Finish(CreateMac(key, length), inputStream, length);
    }

    private IMac CreateMac(byte[] key, int outputLength)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException("The key length does not match this algorithm.", nameof(key));
        }

        if (outputLength < _minimumTagSizeBytes || outputLength > TagSizeBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength));
        }

        var mac = _createMac();
        mac.Init(new KeyParameter(key));
        return mac;
    }
}
