using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IEncryptionAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Encryption;
    
    byte[] GenerateKey(int keySizeInBits = 0);
    
    byte[] GenerateIv(int length = 0);
    
    (byte[] CipherText, byte[]? Tag, byte[]? Iv) Encrypt(
        byte[] data, 
        byte[] key, 
        byte[]? iv = null
    );
    
    byte[] Decrypt(
        byte[] cipherText, 
        byte[] key, 
        byte[]? iv = null, 
        byte[]? tag = null
    );

    (byte[]? Tag, byte[]? Iv) Encrypt(
        Stream inputStream, 
        Stream outputStream, 
        byte[] key, 
        byte[]? iv = null
    );
    
    void Decrypt(
        Stream inputStream, 
        Stream outputStream, 
        byte[] key, 
        byte[]? iv = null, 
        byte[]? tag = null
    );
}