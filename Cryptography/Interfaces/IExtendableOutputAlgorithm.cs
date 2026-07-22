using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IExtendableOutputAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.Digest;

    int DefaultOutputSizeBytes { get; }

    byte[] Compute(byte[] data, int outputLength);

    byte[] Compute(Stream inputStream, int outputLength);
}
