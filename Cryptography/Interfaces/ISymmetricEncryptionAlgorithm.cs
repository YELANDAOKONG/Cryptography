using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface ISymmetricEncryptionAlgorithm : IEncryptionAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.Encryption;

    int KeySizeBytes { get; }

    byte[] GenerateKey();
}
