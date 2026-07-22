using Cryptography.Interfaces;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Derivation.Base;

public abstract class Pbkdf2Base : IPasswordDerivationAlgorithm
{
    private readonly Func<IDigest> _digestFactory;
    private readonly int _iterations;
    private readonly string _identifier;

    protected Pbkdf2Base(string identifier, Func<IDigest> digestFactory, int iterations)
    {
        if (iterations <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(iterations),
                "Iteration count must be greater than zero.");
        }

        _identifier = identifier;
        _digestFactory = digestFactory;
        _iterations = iterations;
    }

    public string Identifier => _identifier;

    public int Iterations => _iterations;

    public int DefaultSaltSizeBytes => 32;

    public byte[] GenerateSalt() => GenerateSalt(DefaultSaltSizeBytes);

    public byte[] GenerateSalt(int length)
    {
        if (length <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Salt length must be greater than zero.");
        }

        return System.Security.Cryptography.RandomNumberGenerator.GetBytes(length);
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
            throw new ArgumentException("Salt cannot be null or empty for PBKDF2.", nameof(salt));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                "Output length must be greater than zero.");
        }

        var generator = new Pkcs5S2ParametersGenerator(_digestFactory());
        generator.Init(password, salt, _iterations);
        var parameters = (KeyParameter)generator.GenerateDerivedMacParameters(outputLength * 8);
        return parameters.GetKey();
    }
}
