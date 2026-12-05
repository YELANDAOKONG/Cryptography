using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encryption.Base;

/// <summary>AES-CTR with a full-width big-endian counter. Counter blocks must never repeat under a key.</summary>
public abstract class AesCtrAlgorithmBase : ICtrEncryptionAlgorithm
{
    protected AesCtrAlgorithmBase(string identifier, int keySizeBytes)
    {
        Identifier = identifier;
        KeySizeBytes = keySizeBytes;
    }

    public string Identifier { get; }
    public int KeySizeBytes { get; }
    public int CounterSizeBytes => 16;

    public byte[] GenerateKey() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public byte[] Encrypt(byte[] plaintext, byte[] key, byte[] initialCounter)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        return Transform(plaintext, key, initialCounter);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[] initialCounter)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        return Transform(cipherText, key, initialCounter);
    }

    public void Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[] initialCounter) =>
        Transform(inputStream, outputStream, key, initialCounter);

    public void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[] initialCounter) =>
        Transform(inputStream, outputStream, key, initialCounter);

    private byte[] Transform(byte[] input, byte[] key, byte[] initialCounter)
    {
        var cipher = CreateCipher(key, initialCounter);
        var output = new byte[input.Length];
        var count = cipher.ProcessBytes(input, output);
        cipher.DoFinal(output.AsSpan(count));
        return output;
    }

    private void Transform(Stream inputStream, Stream outputStream, byte[] key, byte[] initialCounter)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        var cipher = CreateCipher(key, initialCounter);
        Span<byte> input = stackalloc byte[4096];
        Span<byte> output = stackalloc byte[4096];
        try
        {
            int bytesRead;
            while ((bytesRead = inputStream.Read(input)) > 0)
            {
                var count = cipher.ProcessBytes(input[..bytesRead], output);
                outputStream.Write(output[..count]);
            }

            var finalCount = cipher.DoFinal(output);
            outputStream.Write(output[..finalCount]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(output);
        }
    }

    private BufferedBlockCipher CreateCipher(byte[] key, byte[] initialCounter)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(initialCounter);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException("The key length does not match this algorithm.", nameof(key));
        }

        if (initialCounter.Length != CounterSizeBytes)
        {
            throw new ArgumentException("The initial counter block must be 16 bytes.", nameof(initialCounter));
        }

        var cipher = new BufferedBlockCipher(new SicBlockCipher(AesUtilities.CreateEngine()));
        cipher.Init(true, new ParametersWithIV(new KeyParameter(key), initialCounter));
        return cipher;
    }
}
