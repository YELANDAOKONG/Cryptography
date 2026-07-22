using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IDigestAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.Digest;

    int DigestSizeBytes { get; }

    byte[] Compute(byte[] data);

    byte[] Compute(Stream inputStream);
}
