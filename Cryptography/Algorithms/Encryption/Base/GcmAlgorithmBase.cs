using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encryption.Base;

public abstract class GcmAlgorithmBase : IEncryptionAlgorithm
{
    private const int MacSizeBits = 128;
    private const int MacSizeBytes = MacSizeBits / 8;
    private const int DefaultIvSize = 12; // Standard 96-bit IV for GCM

    public abstract string Identifier();
    
    protected abstract IBlockCipher CreateBlockCipher();
    
    protected virtual int DefaultKeySizeBits => 256;

    public byte[] GenerateKey(int keySizeInBits = 0)
    {
        if (keySizeInBits == 0) keySizeInBits = DefaultKeySizeBits;
        return RandomNumberGenerator.GetBytes(keySizeInBits / 8);
    }

    public byte[] GenerateIv(int length = 0)
    {
        if (length == 0) length = DefaultIvSize;
        return RandomNumberGenerator.GetBytes(length);
    }

    public (byte[] CipherText, byte[]? Tag, byte[]? Iv) Encrypt(byte[] data, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(key);

        iv ??= GenerateIv();
        
        var cipher = new GcmBlockCipher(CreateBlockCipher());
        var parameters = new AeadParameters(new KeyParameter(key), MacSizeBits, iv);
        cipher.Init(true, parameters);

        var outputSize = cipher.GetOutputSize(data.Length);
        var outputBuffer = new byte[outputSize];
        
        var len = cipher.ProcessBytes(data, 0, data.Length, outputBuffer, 0);
        len += cipher.DoFinal(outputBuffer, len);

        // BouncyCastle appends the tag to the ciphertext. We need to split it.
        if (len < MacSizeBytes)
        {
            throw new CryptographicException("Encryption failed: Output is too short to contain a MAC.");
        }

        var tag = new byte[MacSizeBytes];
        var cipherText = new byte[len - MacSizeBytes];
        
        Array.Copy(outputBuffer, len - MacSizeBytes, tag, 0, MacSizeBytes);
        Array.Copy(outputBuffer, 0, cipherText, 0, len - MacSizeBytes);

        return (cipherText, tag, iv);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[]? iv = null, byte[]? tag = null)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentNullException.ThrowIfNull(key);
        
        if (iv is null) throw new ArgumentNullException(nameof(iv), "IV is required for GCM decryption.");
        if (tag is null) throw new ArgumentNullException(nameof(tag), "Tag is required for GCM decryption.");

        var cipher = new GcmBlockCipher(CreateBlockCipher());
        var parameters = new AeadParameters(new KeyParameter(key), MacSizeBits, iv);
        cipher.Init(false, parameters);

        // Reconstruct BC input: CipherText + Tag
        var inputLength = cipherText.Length + tag.Length;
        var inputBuffer = new byte[inputLength];
        Array.Copy(cipherText, 0, inputBuffer, 0, cipherText.Length);
        Array.Copy(tag, 0, inputBuffer, cipherText.Length, tag.Length);

        var outputSize = cipher.GetOutputSize(inputLength);
        var outputBuffer = new byte[outputSize];

        try 
        {
            var len = cipher.ProcessBytes(inputBuffer, 0, inputLength, outputBuffer, 0);
            len += cipher.DoFinal(outputBuffer, len);
            
            return outputBuffer[..len];
        }
        catch (InvalidCipherTextException)
        {
            throw new CryptographicException("Decryption failed. The tag doesn't match the data (Tampering detected).");
        }
    }

    public (byte[]? Tag, byte[]? Iv) Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ArgumentNullException.ThrowIfNull(key);

        iv ??= GenerateIv();

        var cipher = new GcmBlockCipher(CreateBlockCipher());
        var parameters = new AeadParameters(new KeyParameter(key), MacSizeBits, iv);
        cipher.Init(true, parameters);

        var buffer = new byte[4096];
        var outputBuffer = new byte[4096 + 16]; // Allow space for expansion
        int read;
        
        while ((read = inputStream.Read(buffer)) > 0)
        {
            var len = cipher.ProcessBytes(buffer, 0, read, outputBuffer, 0);
            if (len > 0) outputStream.Write(outputBuffer, 0, len);
        }

        var finalBuffer = new byte[MacSizeBytes + 16];
        var finalLen = cipher.DoFinal(finalBuffer, 0);
        
        // The last MacSizeBytes of the final output is the Tag.
        // The rest is the remaining ciphertext.
        var cipherPartLen = finalLen - MacSizeBytes;
        
        if (cipherPartLen > 0) outputStream.Write(finalBuffer, 0, cipherPartLen);
        
        var tag = new byte[MacSizeBytes];
        Array.Copy(finalBuffer, cipherPartLen, tag, 0, MacSizeBytes);

        return (tag, iv);
    }

    public void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null, byte[]? tag = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ArgumentNullException.ThrowIfNull(key);
        if (iv is null) throw new ArgumentNullException(nameof(iv), "IV is required for GCM decryption.");
        if (tag is null) throw new ArgumentNullException(nameof(tag), "Tag is required for GCM decryption.");

        var cipher = new GcmBlockCipher(CreateBlockCipher());
        var parameters = new AeadParameters(new KeyParameter(key), MacSizeBits, iv);
        cipher.Init(false, parameters);

        // Process stream content
        var buffer = new byte[4096];
        var outputBuffer = new byte[4096 + 16];
        int read;
        
        while ((read = inputStream.Read(buffer)) > 0)
        {
            var len = cipher.ProcessBytes(buffer, 0, read, outputBuffer, 0);
            if (len > 0) outputStream.Write(outputBuffer, 0, len);
        }
        
        // Feed the tag into the cipher logic to verify integrity
        var tagLen = cipher.ProcessBytes(tag, 0, tag.Length, outputBuffer, 0);
        if (tagLen > 0) outputStream.Write(outputBuffer, 0, tagLen);
        
        try
        {
            var finalLen = cipher.DoFinal(outputBuffer, 0);
            if (finalLen > 0) outputStream.Write(outputBuffer, 0, finalLen);
        }
        catch (InvalidCipherTextException)
        {
            throw new CryptographicException("Decryption failed. The tag doesn't match the data.");
        }
    }
}
