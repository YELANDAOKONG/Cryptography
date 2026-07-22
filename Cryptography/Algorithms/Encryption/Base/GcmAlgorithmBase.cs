using System.Security.Cryptography;

using Cryptography.Interfaces;
using Cryptography.Models;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encryption.Base;

public abstract class GcmAlgorithmBase : IAuthenticatedEncryptionAlgorithm
{
    private const int MacSizeBits = 128;
    private const int DefaultNonceSizeBytes = 12;

    public abstract string Identifier { get; }

    public int KeySizeBytes => DefaultKeySizeBits / 8;

    public int NonceSizeBytes => DefaultNonceSizeBytes;

    public int TagSizeBytes => MacSizeBits / 8;

    protected abstract IBlockCipher CreateBlockCipher();

    protected virtual int DefaultKeySizeBits => 256;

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

        var cipher = CreateCipher(forEncryption: true, key, nonce, associatedData);
        var outputBuffer = new byte[cipher.GetOutputSize(plaintext.Length)];
        var outputLength = cipher.ProcessBytes(plaintext, 0, plaintext.Length, outputBuffer, 0);
        outputLength += cipher.DoFinal(outputBuffer, outputLength);

        var cipherTextLength = outputLength - TagSizeBytes;
        var cipherText = outputBuffer[..cipherTextLength];
        var tag = outputBuffer[cipherTextLength..outputLength];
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

        var input = new byte[cipherText.Length + tag.Length];
        cipherText.CopyTo(input, 0);
        tag.CopyTo(input, cipherText.Length);

        var cipher = CreateCipher(forEncryption: false, key, nonce, associatedData);
        var outputBuffer = new byte[cipher.GetOutputSize(input.Length)];

        try
        {
            var outputLength = cipher.ProcessBytes(input, 0, input.Length, outputBuffer, 0);
            outputLength += cipher.DoFinal(outputBuffer, outputLength);
            return outputBuffer[..outputLength];
        }
        catch (InvalidCipherTextException exception)
        {
            throw new CryptographicException("Decryption failed because authentication did not succeed.", exception);
        }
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
        ValidateKey(key);

        nonce ??= GenerateNonce();
        ValidateNonce(nonce);

        var cipher = CreateCipher(forEncryption: true, key, nonce, associatedData);
        var inputBuffer = new byte[4096];
        var outputBuffer = new byte[4112];
        int bytesRead;

        while ((bytesRead = inputStream.Read(inputBuffer, 0, inputBuffer.Length)) > 0)
        {
            var outputLength = cipher.ProcessBytes(inputBuffer, 0, bytesRead, outputBuffer, 0);
            if (outputLength > 0)
            {
                outputStream.Write(outputBuffer, 0, outputLength);
            }
        }

        var finalBuffer = new byte[TagSizeBytes + 16];
        var finalLength = cipher.DoFinal(finalBuffer, 0);
        var cipherTextLength = finalLength - TagSizeBytes;
        if (cipherTextLength > 0)
        {
            outputStream.Write(finalBuffer, 0, cipherTextLength);
        }

        var tag = finalBuffer[cipherTextLength..finalLength];
        return new AuthenticatedEncryptionMetadata(tag, nonce);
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
        ValidateKey(key);
        ValidateNonce(nonce);
        ValidateTag(tag);

        var cipher = CreateCipher(forEncryption: false, key, nonce, associatedData);
        var inputBuffer = new byte[4096];
        var outputBuffer = new byte[4112];
        using var plaintextBuffer = new MemoryStream();

        try
        {
            int bytesRead;
            while ((bytesRead = inputStream.Read(inputBuffer, 0, inputBuffer.Length)) > 0)
            {
                var outputLength = cipher.ProcessBytes(inputBuffer, 0, bytesRead, outputBuffer, 0);
                if (outputLength > 0)
                {
                    plaintextBuffer.Write(outputBuffer, 0, outputLength);
                }
            }

            var tagOutputLength = cipher.ProcessBytes(tag, 0, tag.Length, outputBuffer, 0);
            if (tagOutputLength > 0)
            {
                plaintextBuffer.Write(outputBuffer, 0, tagOutputLength);
            }

            var finalLength = cipher.DoFinal(outputBuffer, 0);
            if (finalLength > 0)
            {
                plaintextBuffer.Write(outputBuffer, 0, finalLength);
            }
        }
        catch (InvalidCipherTextException exception)
        {
            throw new CryptographicException("Decryption failed because authentication did not succeed.", exception);
        }

        plaintextBuffer.Position = 0;
        plaintextBuffer.CopyTo(outputStream);
    }

    private GcmBlockCipher CreateCipher(
        bool forEncryption,
        byte[] key,
        byte[] nonce,
        byte[]? associatedData)
    {
        var cipher = new GcmBlockCipher(CreateBlockCipher());
        var parameters = new AeadParameters(new KeyParameter(key), MacSizeBits, nonce, associatedData);
        cipher.Init(forEncryption, parameters);
        return cipher;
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
