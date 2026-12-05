using System.Security.Cryptography;
using Cryptography.Interfaces;
using Cryptography.Models;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encryption.Base;

/// <summary>Provides an AEAD implementation that buffers stream input before writing output.</summary>
public abstract class BufferedAeadAlgorithmBase : IAuthenticatedEncryptionAlgorithm
{
    protected BufferedAeadAlgorithmBase(string identifier, int keySizeBytes, int nonceSizeBytes, int tagSizeBytes)
    {
        Identifier = identifier;
        KeySizeBytes = keySizeBytes;
        NonceSizeBytes = nonceSizeBytes;
        TagSizeBytes = tagSizeBytes;
    }

    public string Identifier { get; }
    public int KeySizeBytes { get; }
    public int NonceSizeBytes { get; }
    public int TagSizeBytes { get; }
    public virtual int MaximumMessageSizeBytes => int.MaxValue - TagSizeBytes;

    public byte[] GenerateKey() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public byte[] GenerateNonce() => RandomNumberGenerator.GetBytes(NonceSizeBytes);

    protected abstract IAeadCipher CreateCipher();

    public AuthenticatedEncryptionResult Encrypt(
        byte[] plaintext, byte[] key, byte[]? nonce = null, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(plaintext.Length, MaximumMessageSizeBytes, nameof(plaintext));
        nonce ??= GenerateNonce();
        var cipher = InitializeCipher(true, key, nonce, associatedData);
        return Encrypt(plaintext.AsSpan(), cipher, nonce);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[] nonce, byte[] tag, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(cipherText.Length, MaximumMessageSizeBytes, nameof(cipherText));
        ValidateTag(tag);
        var cipher = InitializeCipher(false, key, nonce, associatedData);
        return Decrypt(cipherText.AsSpan(), tag, cipher);
    }

    public AuthenticatedEncryptionMetadata Encrypt(
        Stream inputStream, Stream outputStream, byte[] key, byte[]? nonce = null, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        nonce ??= GenerateNonce();
        var cipher = InitializeCipher(true, key, nonce, associatedData);
        using var buffer = new MemoryStream();
        try
        {
            ReadMessage(inputStream, buffer);
            var result = Encrypt(buffer.GetBuffer().AsSpan(0, (int)buffer.Length), cipher, nonce);
            outputStream.Write(result.CipherText);
            return new AuthenticatedEncryptionMetadata(result.Tag, result.Nonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
        }
    }

    public void Decrypt(
        Stream inputStream, Stream outputStream, byte[] key, byte[] nonce, byte[] tag, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ValidateTag(tag);
        var cipher = InitializeCipher(false, key, nonce, associatedData);
        using var buffer = new MemoryStream();
        ReadMessage(inputStream, buffer);
        var plaintext = Decrypt(buffer.GetBuffer().AsSpan(0, (int)buffer.Length), tag, cipher);
        try
        {
            outputStream.Write(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private AuthenticatedEncryptionResult Encrypt(ReadOnlySpan<byte> plaintext, IAeadCipher cipher, byte[] nonce)
    {
        var output = new byte[cipher.GetOutputSize(plaintext.Length)];
        var count = cipher.ProcessBytes(plaintext, output);
        count += cipher.DoFinal(output.AsSpan(count));
        return new AuthenticatedEncryptionResult(output[..(count - TagSizeBytes)], output[(count - TagSizeBytes)..count], nonce);
    }

    private static byte[] Decrypt(ReadOnlySpan<byte> cipherText, byte[] tag, IAeadCipher cipher)
    {
        var plaintext = new byte[cipher.GetOutputSize(checked(cipherText.Length + tag.Length))];
        try
        {
            var count = cipher.ProcessBytes(cipherText, plaintext);
            count += cipher.ProcessBytes(tag, plaintext.AsSpan(count));
            cipher.DoFinal(plaintext.AsSpan(count));
            return plaintext;
        }
        catch (InvalidCipherTextException exception)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Authenticated decryption failed.", exception);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private IAeadCipher InitializeCipher(bool encrypt, byte[] key, byte[] nonce, byte[]? associatedData)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(nonce);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException("The key length does not match this algorithm.", nameof(key));
        }

        if (nonce.Length != NonceSizeBytes)
        {
            throw new ArgumentException("The nonce length does not match this configuration.", nameof(nonce));
        }

        var cipher = CreateCipher();
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), TagSizeBytes * 8, nonce, associatedData));
        return cipher;
    }

    private void ValidateTag(byte[] tag)
    {
        ArgumentNullException.ThrowIfNull(tag);
        if (tag.Length != TagSizeBytes)
        {
            throw new ArgumentException("The tag length does not match this configuration.", nameof(tag));
        }
    }

    private void ReadMessage(Stream inputStream, MemoryStream destination)
    {
        Span<byte> buffer = stackalloc byte[4096];
        try
        {
            int bytesRead;
            while ((bytesRead = inputStream.Read(buffer)) > 0)
            {
                if (destination.Length + bytesRead > MaximumMessageSizeBytes)
                {
                    throw new ArgumentOutOfRangeException(nameof(inputStream), "The message exceeds the algorithm's size limit.");
                }

                destination.Write(buffer[..bytesRead]);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
