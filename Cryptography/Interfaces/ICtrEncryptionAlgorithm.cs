namespace Cryptography.Interfaces;

/// <summary>Transforms data with a caller-supplied initial counter block.</summary>
public interface ICtrEncryptionAlgorithm : ISymmetricEncryptionAlgorithm
{
    int CounterSizeBytes { get; }

    byte[] Encrypt(byte[] plaintext, byte[] key, byte[] initialCounter);

    byte[] Decrypt(byte[] cipherText, byte[] key, byte[] initialCounter);

    void Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[] initialCounter);

    void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[] initialCounter);
}
