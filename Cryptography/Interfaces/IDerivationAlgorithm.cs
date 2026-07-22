using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IDerivationAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Derivation;

    byte[] GenerateSalt(int length = 32);
    
    byte[] DeriveKey(
        byte[] inputKeyMaterial, 
        byte[]? salt = null, 
        int outputLength = 32,
        byte[]? info = null
    );
}