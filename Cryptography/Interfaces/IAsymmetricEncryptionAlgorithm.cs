using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IAsymmetricEncryptionAlgorithm : IEncryptionAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.AsymmetricEncryption;

    int KeySizeBits { get; }

    int MaxPlaintextSizeBytes { get; }

    (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair();

    byte[] Encrypt(byte[] plaintext, byte[] publicKey);

    byte[] Decrypt(byte[] cipherText, byte[] privateKey);
}
