using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IExchangeAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Exchange;
    
    (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair();
    
    byte[] DeriveSharedSecret(byte[] privateKey, byte[] otherPartyPublicKey);
}