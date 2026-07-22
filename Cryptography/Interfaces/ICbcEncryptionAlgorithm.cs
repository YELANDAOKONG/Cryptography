using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface ICbcEncryptionAlgorithm : ISymmetricEncryptionAlgorithm
{
    int IvSizeBytes { get; }

    byte[] GenerateIv();

    SymmetricEncryptionResult Encrypt(byte[] plaintext, byte[] key, byte[]? iv = null);

    byte[] Decrypt(byte[] cipherText, byte[] key, byte[] iv);

    byte[] Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null);

    void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[] iv);
}
