using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Derivation.Base;

public abstract class Pbkdf2Base : IDerivationAlgorithm
{
    private readonly HashAlgorithmName _hashAlgorithm;
    private readonly int _iterations;
    private readonly string _identifier;

    protected Pbkdf2Base(string identifier, HashAlgorithmName hashAlgorithm, int iterations)
    {
        _identifier = identifier;
        _hashAlgorithm = hashAlgorithm;
        _iterations = iterations;
    }

    public string Identifier() => _identifier;

    public byte[] GenerateSalt(int length = 32) => RandomNumberGenerator.GetBytes(length);

    public byte[] DeriveKey(byte[] inputKeyMaterial, byte[]? salt = null, int outputLength = 32, byte[]? info = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);
        
        // Salt is mandatory for PBKDF2 security
        if (salt is null || salt.Length == 0)
            throw new ArgumentException("Salt cannot be null or empty for PBKDF2.", nameof(salt));

        return Rfc2898DeriveBytes.Pbkdf2(
            inputKeyMaterial,
            salt,
            _iterations,
            _hashAlgorithm,
            outputLength
        );
    }
}