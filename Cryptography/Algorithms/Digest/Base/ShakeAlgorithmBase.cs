using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;

namespace Cryptography.Algorithms.Digest.Base;

public abstract class ShakeAlgorithmBase : IDigestAlgorithm
{
    private readonly IXof _digest;
    private readonly int _defaultOutputLength;
    private readonly string _identifier;

    protected ShakeAlgorithmBase(IXof digest, int defaultOutputLength, string identifier)
    {
        _digest = digest;
        _defaultOutputLength = defaultOutputLength;
        _identifier = identifier;
    }

    public string Identifier() => _identifier;

    public byte[] Compute(byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(data);

        // For XOF, outputLength is the desired generation length.
        // If not specified, use the algorithm's default security strength length.
        var length = outputLength ?? _defaultOutputLength;
        var output = new byte[length];

        _digest.BlockUpdate(data, 0, data.Length);
        _digest.Output(output, 0, length);
        _digest.Reset();

        return output;
    }

    public byte[] Compute(Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);

        var length = outputLength ?? _defaultOutputLength;
        var output = new byte[length];
        var buffer = new byte[4096]; // 4KB buffer
        int bytesRead;

        while ((bytesRead = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            _digest.BlockUpdate(buffer, 0, bytesRead);
        }

        _digest.Output(output, 0, length);
        _digest.Reset();

        return output;
    }
}