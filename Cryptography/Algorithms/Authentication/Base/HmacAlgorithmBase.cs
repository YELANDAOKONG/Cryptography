using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Authentication.Base;

public abstract class HmacAlgorithmBase : IAuthenticationAlgorithm
{
    private readonly Func<IDigest> _digestFactory;
    private readonly string _identifier;

    protected HmacAlgorithmBase(Func<IDigest> digestFactory, string identifier)
    {
        _digestFactory = digestFactory;
        _identifier = identifier;
    }

    public string Identifier => _identifier;

    public byte[] Compute(byte[] key, byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(data);

        var hmac = new HMac(_digestFactory());
        hmac.Init(new KeyParameter(key));
        hmac.BlockUpdate(data, 0, data.Length);

        var result = new byte[hmac.GetMacSize()];
        hmac.DoFinal(result, 0);

        return AdjustOutputLength(result, outputLength);
    }

    public byte[] Compute(byte[] key, Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(inputStream);

        var hmac = new HMac(_digestFactory());
        hmac.Init(new KeyParameter(key));

        var buffer = new byte[4096];
        int bytesRead;
        while ((bytesRead = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            hmac.BlockUpdate(buffer, 0, bytesRead);
        }

        var result = new byte[hmac.GetMacSize()];
        hmac.DoFinal(result, 0);

        return AdjustOutputLength(result, outputLength);
    }

    private static byte[] AdjustOutputLength(byte[] result, int? outputLength)
    {
        if (!outputLength.HasValue || outputLength.Value == result.Length)
        {
            return result;
        }

        if (outputLength.Value <= 0 || outputLength.Value > result.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), 
                "Output length must be between one and the algorithm's MAC size.");
        }

        // Truncate if requested length is smaller (standard HMAC behavior)
        return result[..outputLength.Value];
    }
}
