using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Digest.Base;

public abstract class DigestAlgorithmBase : IDigestAlgorithm
{
    public abstract string Identifier { get; }

    protected abstract HashAlgorithm CreateHashAlgorithm();

    public int DigestSizeBytes
    {
        get
        {
            using var algorithm = CreateHashAlgorithm();
            return algorithm.HashSize / 8;
        }
    }

    public byte[] Compute(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        using var algorithm = CreateHashAlgorithm();
        return algorithm.ComputeHash(data);
    }

    public byte[] Compute(Stream inputStream)
    {
        ArgumentNullException.ThrowIfNull(inputStream);

        using var algorithm = CreateHashAlgorithm();
        return algorithm.ComputeHash(inputStream);
    }
}
