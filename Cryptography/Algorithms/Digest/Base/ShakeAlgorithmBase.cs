using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;

namespace Cryptography.Algorithms.Digest.Base;

public abstract class ShakeAlgorithmBase : IExtendableOutputAlgorithm
{
    private readonly Func<IXof> _digestFactory;
    private readonly int _defaultOutputLength;
    private readonly string _identifier;

    protected ShakeAlgorithmBase(Func<IXof> digestFactory, int defaultOutputLength, string identifier)
    {
        _digestFactory = digestFactory;
        _defaultOutputLength = defaultOutputLength;
        _identifier = identifier;
    }

    public string Identifier => _identifier;

    public int DefaultOutputSizeBytes => _defaultOutputLength;

    public byte[] Compute(byte[] data, int outputLength)
    {
        ArgumentNullException.ThrowIfNull(data);
        ValidateOutputLength(outputLength);

        var digest = _digestFactory();
        var output = new byte[outputLength];

        digest.BlockUpdate(data, 0, data.Length);
        digest.Output(output, 0, outputLength);

        return output;
    }

    public byte[] Compute(Stream inputStream, int outputLength)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ValidateOutputLength(outputLength);

        var digest = _digestFactory();
        var output = new byte[outputLength];
        var buffer = new byte[4096];
        int bytesRead;

        while ((bytesRead = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            digest.BlockUpdate(buffer, 0, bytesRead);
        }

        digest.Output(output, 0, outputLength);

        return output;
    }

    private static void ValidateOutputLength(int outputLength)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                "Output length must be greater than zero.");
        }
    }
}
