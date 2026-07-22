using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IDigestAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Digest;
    
    byte[] Compute(byte[] data, int? outputLength = null);

    byte[] Compute(Stream inputStream, int? outputLength = null);
}