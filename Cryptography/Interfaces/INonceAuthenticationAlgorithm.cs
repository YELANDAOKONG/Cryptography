using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface INonceAuthenticationAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.Authentication;

    int KeySizeBytes { get; }
    int NonceSizeBytes { get; }
    int TagSizeBytes { get; }

    byte[] Compute(byte[] key, byte[] nonce, byte[] data, int? outputLength = null);

    byte[] Compute(byte[] key, byte[] nonce, Stream inputStream, int? outputLength = null);
}
