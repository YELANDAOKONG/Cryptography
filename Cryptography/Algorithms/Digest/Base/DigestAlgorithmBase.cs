using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Digest.Base;

public abstract class DigestAlgorithmBase : IDigestAlgorithm
{
    public abstract string Identifier();

    protected abstract HashAlgorithm CreateHashAlgorithm();

    public byte[] Compute(byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(data);

        using var algorithm = CreateHashAlgorithm();
        var hash = algorithm.ComputeHash(data);

        return ProcessOutput(hash, outputLength);
    }

    public byte[] Compute(Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);

        using var algorithm = CreateHashAlgorithm();
        var hash = algorithm.ComputeHash(inputStream);

        return ProcessOutput(hash, outputLength);
    }

    private static byte[] ProcessOutput(byte[] hash, int? outputLength)
    {
        if (outputLength is null || outputLength.Value == hash.Length)
        {
            return hash;
        }

        if (outputLength.Value > hash.Length)
        {
            throw new ArgumentException(
                $"Requested output length ({outputLength.Value}) exceeds the algorithm's hash size ({hash.Length}).", 
                nameof(outputLength)
            );
        }

        return hash[..outputLength.Value];
    }
}