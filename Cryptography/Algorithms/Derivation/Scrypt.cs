using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Generators;

namespace Cryptography.Algorithms.Derivation;

public class Scrypt : IDerivationAlgorithm
{
    private readonly int _n;
    private readonly int _r;
    private readonly int _p;

    /// <summary>
    /// Initializes Scrypt with standard default parameters (N=32768, r=8, p=1).
    /// </summary>
    public Scrypt() : this(32768, 8, 1) { }

    /// <summary>
    /// Initializes Scrypt with custom cost parameters.
    /// </summary>
    /// <param name="n">CPU/Memory cost parameter. Must be a power of 2.</param>
    /// <param name="r">Block size parameter.</param>
    /// <param name="p">Parallelization parameter.</param>
    public Scrypt(int n, int r, int p)
    {
        _n = n;
        _r = r;
        _p = p;
    }

    public string Identifier() => "SCRYPT";

    public byte[] GenerateSalt(int length = 32) => RandomNumberGenerator.GetBytes(length);

    public byte[] DeriveKey(byte[] inputKeyMaterial, byte[]? salt = null, int outputLength = 32, byte[]? info = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);
        
        if (salt is null || salt.Length == 0)
            throw new ArgumentException("Salt is required for Scrypt.", nameof(salt));

        return SCrypt.Generate(inputKeyMaterial, salt, _n, _r, _p, outputLength);
    }
}