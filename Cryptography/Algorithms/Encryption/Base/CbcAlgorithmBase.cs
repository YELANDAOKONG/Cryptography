using System.Security.Cryptography;

using Cryptography.Interfaces;
using Cryptography.Models;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encryption.Base;

public abstract class CbcAlgorithmBase : ICbcEncryptionAlgorithm
{
    public abstract string Identifier { get; }

    public int KeySizeBytes => DefaultKeySizeBits / 8;

    public int IvSizeBytes => BlockSizeBytes;

    protected abstract IBlockCipher CreateBlockCipher();

    protected virtual int DefaultKeySizeBits => 256;

    protected virtual int BlockSizeBytes => 16;

    public byte[] GenerateKey() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public byte[] GenerateIv() => RandomNumberGenerator.GetBytes(IvSizeBytes);

    public SymmetricEncryptionResult Encrypt(byte[] plaintext, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ValidateKey(key);

        iv ??= GenerateIv();
        ValidateIv(iv);

        var cipher = CreateCipher(forEncryption: true, key, iv);
        var outputBuffer = new byte[cipher.GetOutputSize(plaintext.Length)];
        var outputLength = cipher.ProcessBytes(plaintext, 0, plaintext.Length, outputBuffer, 0);
        outputLength += cipher.DoFinal(outputBuffer, outputLength);

        return new SymmetricEncryptionResult(outputBuffer[..outputLength], iv);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[] iv)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ValidateKey(key);
        ValidateIv(iv);

        var cipher = CreateCipher(forEncryption: false, key, iv);
        var outputBuffer = new byte[cipher.GetOutputSize(cipherText.Length)];

        try
        {
            var outputLength = cipher.ProcessBytes(cipherText, 0, cipherText.Length, outputBuffer, 0);
            outputLength += cipher.DoFinal(outputBuffer, outputLength);
            return outputBuffer[..outputLength];
        }
        catch (CryptoException exception)
        {
            throw new CryptographicException("Decryption failed. Invalid padding, key, or IV.", exception);
        }
    }

    public byte[] Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ValidateKey(key);

        iv ??= GenerateIv();
        ValidateIv(iv);

        var cipher = CreateCipher(forEncryption: true, key, iv);
        ProcessStream(inputStream, outputStream, cipher);
        return iv;
    }

    public void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[] iv)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ValidateKey(key);
        ValidateIv(iv);

        var cipher = CreateCipher(forEncryption: false, key, iv);
        using var plaintextBuffer = new MemoryStream();
        ProcessStream(inputStream, plaintextBuffer, cipher);
        plaintextBuffer.Position = 0;
        plaintextBuffer.CopyTo(outputStream);
    }

    private PaddedBufferedBlockCipher CreateCipher(bool forEncryption, byte[] key, byte[] iv)
    {
        var cbcCipher = new CbcBlockCipher(CreateBlockCipher());
        var cipher = new PaddedBufferedBlockCipher(cbcCipher, new Pkcs7Padding());
        cipher.Init(forEncryption, new ParametersWithIV(new KeyParameter(key), iv));
        return cipher;
    }

    private static void ProcessStream(Stream input, Stream output, PaddedBufferedBlockCipher cipher)
    {
        var inputBuffer = new byte[4096];
        var outputBuffer = new byte[4128];
        int bytesRead;

        try
        {
            while ((bytesRead = input.Read(inputBuffer, 0, inputBuffer.Length)) > 0)
            {
                var outputLength = cipher.ProcessBytes(inputBuffer, 0, bytesRead, outputBuffer, 0);
                if (outputLength > 0)
                {
                    output.Write(outputBuffer, 0, outputLength);
                }
            }

            var finalLength = cipher.DoFinal(outputBuffer, 0);
            if (finalLength > 0)
            {
                output.Write(outputBuffer, 0, finalLength);
            }
        }
        catch (CryptoException exception)
        {
            throw new CryptographicException("Stream processing failed.", exception);
        }
    }

    private void ValidateKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Key must be {KeySizeBytes} bytes.", nameof(key));
        }
    }

    private void ValidateIv(byte[] iv)
    {
        ArgumentNullException.ThrowIfNull(iv);
        if (iv.Length != IvSizeBytes)
        {
            throw new ArgumentException($"IV must be {IvSizeBytes} bytes.", nameof(iv));
        }
    }
}
