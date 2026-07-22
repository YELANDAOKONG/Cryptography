using System.Security.Cryptography;

using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Algorithms.Encryption;

public class ChaCha20Poly1305 : IAuthenticatedEncryptionAlgorithm
{
    public string Identifier => "CHACHA20-POLY1305";

    public int KeySizeBytes => 32;

    public int NonceSizeBytes => 12;

    public int TagSizeBytes => 16;

    public byte[] GenerateKey() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public byte[] GenerateNonce() => RandomNumberGenerator.GetBytes(NonceSizeBytes);

    public AuthenticatedEncryptionResult Encrypt(
        byte[] plaintext,
        byte[] key,
        byte[]? nonce = null,
        byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ValidateKey(key);

        nonce ??= GenerateNonce();
        ValidateNonce(nonce);

        var cipherText = new byte[plaintext.Length];
        var tag = new byte[TagSizeBytes];

        using var algorithm = new System.Security.Cryptography.ChaCha20Poly1305(key);
        algorithm.Encrypt(nonce, plaintext, cipherText, tag, associatedData);
        return new AuthenticatedEncryptionResult(cipherText, tag, nonce);
    }

    public byte[] Decrypt(
        byte[] cipherText,
        byte[] key,
        byte[] nonce,
        byte[] tag,
        byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ValidateKey(key);
        ValidateNonce(nonce);
        ValidateTag(tag);

        var plaintext = new byte[cipherText.Length];
        using var algorithm = new System.Security.Cryptography.ChaCha20Poly1305(key);
        algorithm.Decrypt(nonce, cipherText, tag, plaintext, associatedData);
        return plaintext;
    }

    public AuthenticatedEncryptionMetadata Encrypt(
        Stream inputStream,
        Stream outputStream,
        byte[] key,
        byte[]? nonce = null,
        byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);

        using var inputBuffer = new MemoryStream();
        inputStream.CopyTo(inputBuffer);
        var result = Encrypt(inputBuffer.ToArray(), key, nonce, associatedData);
        outputStream.Write(result.CipherText);
        return new AuthenticatedEncryptionMetadata(result.Tag, result.Nonce);
    }

    public void Decrypt(
        Stream inputStream,
        Stream outputStream,
        byte[] key,
        byte[] nonce,
        byte[] tag,
        byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);

        using var inputBuffer = new MemoryStream();
        inputStream.CopyTo(inputBuffer);
        var plaintext = Decrypt(inputBuffer.ToArray(), key, nonce, tag, associatedData);
        outputStream.Write(plaintext);
    }

    private void ValidateKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Key must be {KeySizeBytes} bytes.", nameof(key));
        }
    }

    private void ValidateNonce(byte[] nonce)
    {
        ArgumentNullException.ThrowIfNull(nonce);
        if (nonce.Length != NonceSizeBytes)
        {
            throw new ArgumentException($"Nonce must be {NonceSizeBytes} bytes.", nameof(nonce));
        }
    }

    private void ValidateTag(byte[] tag)
    {
        ArgumentNullException.ThrowIfNull(tag);
        if (tag.Length != TagSizeBytes)
        {
            throw new ArgumentException($"Tag must be {TagSizeBytes} bytes.", nameof(tag));
        }
    }
}
