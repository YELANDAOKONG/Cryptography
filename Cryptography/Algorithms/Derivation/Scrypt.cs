using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Generators;

namespace Cryptography.Algorithms.Derivation;

public class Scrypt : IPasswordDerivationAlgorithm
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
        if (n <= 1 || (n & (n - 1)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "N must be a power of two greater than one.");
        }

        if (r <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(r), "Block size must be greater than zero.");
        }

        if (p <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(p), "Parallelization must be greater than zero.");
        }

        _n = n;
        _r = r;
        _p = p;
    }

    public string Identifier => "SCRYPT";

    public int Cost => _n;

    public int BlockSize => _r;

    public int Parallelism => _p;

    public int DefaultSaltSizeBytes => 32;

    public byte[] GenerateSalt() => GenerateSalt(DefaultSaltSizeBytes);

    public byte[] GenerateSalt(int length)
    {
        if (length <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Salt length must be greater than zero.");
        }

        return RandomNumberGenerator.GetBytes(length);
    }

    public byte[] DeriveKey(byte[] password, byte[] salt, int outputLength)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(salt);

        if (password.Length == 0)
        {
            throw new ArgumentException("Password cannot be empty.", nameof(password));
        }

        if (salt.Length == 0)
        {
            throw new ArgumentException("Salt is required for Scrypt.", nameof(salt));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                "Output length must be greater than zero.");
        }

        return SCrypt.Generate(password, salt, _n, _r, _p, outputLength);
    }
}
