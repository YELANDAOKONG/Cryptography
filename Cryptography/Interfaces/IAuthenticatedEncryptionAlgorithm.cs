using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IAuthenticatedEncryptionAlgorithm : ISymmetricEncryptionAlgorithm
{
    int NonceSizeBytes { get; }

    int TagSizeBytes { get; }

    byte[] GenerateNonce();

    AuthenticatedEncryptionResult Encrypt(
        byte[] plaintext,
        byte[] key,
        byte[]? nonce = null,
        byte[]? associatedData = null);

    byte[] Decrypt(
        byte[] cipherText,
        byte[] key,
        byte[] nonce,
        byte[] tag,
        byte[]? associatedData = null);

    AuthenticatedEncryptionMetadata Encrypt(
        Stream inputStream,
        Stream outputStream,
        byte[] key,
        byte[]? nonce = null,
        byte[]? associatedData = null);

    void Decrypt(
        Stream inputStream,
        Stream outputStream,
        byte[] key,
        byte[] nonce,
        byte[] tag,
        byte[]? associatedData = null);
}
