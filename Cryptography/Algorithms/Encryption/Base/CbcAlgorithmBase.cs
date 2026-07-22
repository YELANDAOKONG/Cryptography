using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encryption.Base;

public abstract class CbcAlgorithmBase : IEncryptionAlgorithm
{
    public abstract string Identifier();
    
    protected abstract IBlockCipher CreateBlockCipher();
    
    protected virtual int DefaultKeySizeBits => 256;
    
    protected virtual int BlockSizeBytes => 16; // 128 bits default

    public byte[] GenerateKey(int keySizeInBits = 0)
    {
        if (keySizeInBits == 0) keySizeInBits = DefaultKeySizeBits;
        return RandomNumberGenerator.GetBytes(keySizeInBits / 8);
    }

    public byte[] GenerateIv(int length = 0)
    {
        if (length == 0) length = BlockSizeBytes;
        return RandomNumberGenerator.GetBytes(length);
    }

    public (byte[] CipherText, byte[]? Tag, byte[]? Iv) Encrypt(byte[] data, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(key);

        iv ??= GenerateIv();

        var cbcCipher = new CbcBlockCipher(CreateBlockCipher());
        var cipher = new PaddedBufferedBlockCipher(cbcCipher, new Pkcs7Padding());
        
        var parameters = new ParametersWithIV(new KeyParameter(key), iv);
        cipher.Init(true, parameters);

        var outputSize = cipher.GetOutputSize(data.Length);
        var outputBuffer = new byte[outputSize];
        
        var len = cipher.ProcessBytes(data, 0, data.Length, outputBuffer, 0);
        len += cipher.DoFinal(outputBuffer, len);

        return (outputBuffer[..len], null, iv);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[]? iv = null, byte[]? tag = null)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentNullException.ThrowIfNull(key);
        // IV is required for CBC to decrypt correctly, though some impls might assume zero IV. 
        // We enforce explicit IV for security.
        if (iv is null) throw new ArgumentNullException(nameof(iv), "IV is required for CBC decryption.");

        var cbcCipher = new CbcBlockCipher(CreateBlockCipher());
        var cipher = new PaddedBufferedBlockCipher(cbcCipher, new Pkcs7Padding());
        
        var parameters = new ParametersWithIV(new KeyParameter(key), iv);
        cipher.Init(false, parameters);

        var outputSize = cipher.GetOutputSize(cipherText.Length);
        var outputBuffer = new byte[outputSize];

        try
        {
            var len = cipher.ProcessBytes(cipherText, 0, cipherText.Length, outputBuffer, 0);
            len += cipher.DoFinal(outputBuffer, len);
            
            return outputBuffer[..len];
        }
        catch (CryptoException)
        {
            throw new CryptographicException("Decryption failed. Invalid padding or key/IV.");
        }
    }

    public (byte[]? Tag, byte[]? Iv) Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ArgumentNullException.ThrowIfNull(key);

        iv ??= GenerateIv();

        var cbcCipher = new CbcBlockCipher(CreateBlockCipher());
        var cipher = new PaddedBufferedBlockCipher(cbcCipher, new Pkcs7Padding());
        
        var parameters = new ParametersWithIV(new KeyParameter(key), iv);
        cipher.Init(true, parameters);

        ProcessStream(inputStream, outputStream, cipher);

        return (null, iv);
    }

    public void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null, byte[]? tag = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ArgumentNullException.ThrowIfNull(key);
        if (iv is null) throw new ArgumentNullException(nameof(iv));

        var cbcCipher = new CbcBlockCipher(CreateBlockCipher());
        var cipher = new PaddedBufferedBlockCipher(cbcCipher, new Pkcs7Padding());
        
        var parameters = new ParametersWithIV(new KeyParameter(key), iv);
        cipher.Init(false, parameters);

        ProcessStream(inputStream, outputStream, cipher);
    }

    private static void ProcessStream(Stream input, Stream output, PaddedBufferedBlockCipher cipher)
    {
        var buffer = new byte[4096];
        var outputBuffer = new byte[4096 + 32]; // Space for padding expansion
        int read;
        
        while ((read = input.Read(buffer)) > 0)
        {
            var len = cipher.ProcessBytes(buffer, 0, read, outputBuffer, 0);
            if (len > 0) output.Write(outputBuffer, 0, len);
        }

        try
        {
            var finalLen = cipher.DoFinal(outputBuffer, 0);
            if (finalLen > 0) output.Write(outputBuffer, 0, finalLen);
        }
        catch (CryptoException)
        {
             throw new CryptographicException("Stream processing failed.");
        }
    }
}
