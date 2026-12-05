using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Encryption.Base;

/// <summary>Encrypts storage data units with XTS-AES and supports ciphertext stealing for a partial final block.</summary>
public abstract class AesXtsAlgorithmBase : IXtsEncryptionAlgorithm
{
    private const int BlockSizeBytes = 16;

    protected AesXtsAlgorithmBase(string identifier, int keySizeBytes)
    {
        Identifier = identifier;
        KeySizeBytes = keySizeBytes;
    }

    public string Identifier { get; }
    public int KeySizeBytes { get; }
    public int TweakSizeBytes => BlockSizeBytes;
    public int MaximumDataUnitSizeBytes => BlockSizeBytes * (1 << 20);

    public byte[] GenerateKey()
    {
        var key = RandomNumberGenerator.GetBytes(KeySizeBytes);
        var half = KeySizeBytes / 2;
        while (CryptographicOperations.FixedTimeEquals(key.AsSpan(0, half), key.AsSpan(half)))
        {
            RandomNumberGenerator.Fill(key.AsSpan(half));
        }

        return key;
    }

    public byte[] Encrypt(byte[] plaintext, byte[] key, byte[] tweak)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        return Transform(plaintext, key, tweak, encrypt: true);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[] tweak)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        return Transform(cipherText, key, tweak, encrypt: false);
    }

    private byte[] Transform(ReadOnlySpan<byte> input, byte[] key, byte[] tweak, bool encrypt)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(tweak);
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException("The combined key length does not match this algorithm.", nameof(key));
        }

        if (tweak.Length != TweakSizeBytes)
        {
            throw new ArgumentException("The tweak must be 16 bytes.", nameof(tweak));
        }

        if (input.Length < BlockSizeBytes || input.Length > MaximumDataUnitSizeBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(input), "The data unit must be 16 bytes to 16 MiB.");
        }

        var half = KeySizeBytes / 2;
        if (CryptographicOperations.FixedTimeEquals(key.AsSpan(0, half), key.AsSpan(half)))
        {
            throw new ArgumentException("The two XTS keys must be distinct.", nameof(key));
        }

        var dataKey = key[..half];
        var tweakKey = key[half..];
        var block = new byte[BlockSizeBytes];
        try
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = tweakKey;
            Span<byte> mask = stackalloc byte[BlockSizeBytes];
            aes.EncryptEcb(tweak, mask, PaddingMode.None);

            aes.Key = dataKey;
            using var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
            var output = new byte[input.Length];
            var partialSize = input.Length % BlockSizeBytes;
            var prefixSize = partialSize == 0 ? input.Length : input.Length - partialSize - BlockSizeBytes;

            for (var offset = 0; offset < prefixSize; offset += BlockSizeBytes)
            {
                TransformBlock(transform, input.Slice(offset, BlockSizeBytes), output.AsSpan(offset), mask, block);
                MultiplyByAlpha(mask);
            }

            if (partialSize != 0)
            {
                TransformFinalPair(transform, input[prefixSize..], output.AsSpan(prefixSize), mask, block, encrypt);
            }

            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
            CryptographicOperations.ZeroMemory(tweakKey);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void TransformFinalPair(
        ICryptoTransform transform,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        ReadOnlySpan<byte> mask,
        byte[] block,
        bool encrypt)
    {
        Span<byte> nextMask = stackalloc byte[BlockSizeBytes];
        mask.CopyTo(nextMask);
        MultiplyByAlpha(nextMask);

        // The final short block takes the leading bytes of the transformed penultimate block.
        Span<byte> intermediate = stackalloc byte[BlockSizeBytes];
        TransformBlock(transform, input, intermediate, encrypt ? mask : nextMask, block);
        var partialSize = input.Length - BlockSizeBytes;
        intermediate[..partialSize].CopyTo(output[BlockSizeBytes..]);
        input[BlockSizeBytes..].CopyTo(intermediate);
        TransformBlock(transform, intermediate, output, encrypt ? nextMask : mask, block);
        CryptographicOperations.ZeroMemory(intermediate);
    }

    private static void TransformBlock(
        ICryptoTransform transform, ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> mask, byte[] block)
    {
        for (var index = 0; index < BlockSizeBytes; index++)
        {
            block[index] = (byte)(input[index] ^ mask[index]);
        }

        transform.TransformBlock(block, 0, BlockSizeBytes, block, 0);
        for (var index = 0; index < BlockSizeBytes; index++)
        {
            output[index] = (byte)(block[index] ^ mask[index]);
        }
    }

    private static void MultiplyByAlpha(Span<byte> mask)
    {
        var carry = 0;
        for (var index = 0; index < mask.Length; index++)
        {
            var value = mask[index];
            mask[index] = (byte)((value << 1) | carry);
            carry = value >> 7;
        }

        mask[0] ^= (byte)(0x87 & -carry);
    }
}
