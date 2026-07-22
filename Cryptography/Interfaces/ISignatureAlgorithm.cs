using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface ISignatureAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.Signature;
    
    (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair();
    
    byte[] Sign(byte[] data, byte[] privateKey);
    
    bool Verify(byte[] data, byte[] signature, byte[] publicKey);
}
