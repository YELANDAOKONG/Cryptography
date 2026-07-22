using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Derivation.Base;

public abstract class HkdfBase : IDerivationAlgorithm
{
    public abstract string Identifier();
    
    protected abstract HashAlgorithmName HashAlgorithmName { get; }

    public byte[] GenerateSalt(int length = 32)
    {
        if (length <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Salt length must be greater than zero.");
        }

        return RandomNumberGenerator.GetBytes(length);
    }

    public byte[] DeriveKey(
        byte[] inputKeyMaterial,
        byte[]? salt = null,
        int outputLength = 32,
        byte[]? info = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);

        if (inputKeyMaterial.Length == 0)
        {
            throw new ArgumentException("Input key material cannot be empty.", nameof(inputKeyMaterial));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be greater than zero.");
        }
        
        // .NET's HKDF implementation handles null/empty salt and info correctly according to RFC 5869
        return HKDF.DeriveKey(
            HashAlgorithmName, 
            inputKeyMaterial, 
            outputLength, 
            salt, 
            info
        );
    }
}