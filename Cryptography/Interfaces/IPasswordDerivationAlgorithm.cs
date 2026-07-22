namespace Cryptography.Interfaces;

public interface IPasswordDerivationAlgorithm : IDerivationAlgorithm
{
    int DefaultSaltSizeBytes { get; }

    byte[] GenerateSalt();

    byte[] GenerateSalt(int length);

    byte[] DeriveKey(byte[] password, byte[] salt, int outputLength);
}
