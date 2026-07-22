namespace Cryptography.Interfaces;

public interface IKeyDerivationAlgorithm : IDerivationAlgorithm
{
    byte[] DeriveKey(
        byte[] inputKeyMaterial,
        int outputLength,
        byte[]? salt = null,
        byte[]? context = null);
}
