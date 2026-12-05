namespace Cryptography.Interfaces;

/// <summary>Transforms one storage data unit with a caller-supplied tweak.</summary>
public interface IXtsEncryptionAlgorithm : ISymmetricEncryptionAlgorithm
{
    int TweakSizeBytes { get; }
    int MaximumDataUnitSizeBytes { get; }

    byte[] Encrypt(byte[] plaintext, byte[] key, byte[] tweak);

    byte[] Decrypt(byte[] cipherText, byte[] key, byte[] tweak);
}
