using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IEncapsulationAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Encapsulation;
    
    (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair();
    
    (byte[] CipherText, byte[] SharedSecret) Encapsulate(byte[] publicKey);
    
    byte[] Decapsulate(byte[] cipherText, byte[] privateKey);
}