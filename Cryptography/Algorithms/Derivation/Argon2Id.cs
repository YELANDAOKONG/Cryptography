using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Derivation;

public class Argon2Id : IPasswordDerivationAlgorithm
{
    private readonly int _iterations;
    private readonly int _memory;
    private readonly int _parallelism;

    /// <summary>
    /// Initializes Argon2id with moderate security defaults (OWASP/RFC 9106).
    /// Defaults: 3 Iterations, 64 MB Memory, 4 Parallelism.
    /// </summary>
    public Argon2Id() : this(3, 65536, 4) { }

    /// <summary>
    /// Initializes Argon2id with custom parameters.
    /// </summary>
    /// <param name="iterations">Number of passes (time cost).</param>
    /// <param name="memoryKb">Memory usage in KiB.</param>
    /// <param name="parallelism">Number of lanes (threads).</param>
    public Argon2Id(int iterations, int memoryKb, int parallelism)
    {
        if (iterations <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations), "Iteration count must be greater than zero.");
        }

        if (memoryKb < 8)
        {
            throw new ArgumentOutOfRangeException(nameof(memoryKb), "Memory must be at least 8 KiB.");
        }

        if (parallelism <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(parallelism), "Parallelism must be greater than zero.");
        }

        _iterations = iterations;
        _memory = memoryKb;
        _parallelism = parallelism;
    }

    public string Identifier => "ARGON2ID";

    public int Iterations => _iterations;

    public int MemorySizeKiB => _memory;

    public int Parallelism => _parallelism;

    public int DefaultSaltSizeBytes => 16;

    public byte[] GenerateSalt() => GenerateSalt(DefaultSaltSizeBytes);

    public byte[] GenerateSalt(int length)
    {
        if (length < 8)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Salt length must be at least 8 bytes.");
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

        if (salt.Length < 8)
        {
            throw new ArgumentException("Salt must be at least 8 bytes for Argon2.", nameof(salt));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                "Output length must be greater than zero.");
        }

        var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithIterations(_iterations)
            .WithMemoryAsKB(_memory)
            .WithParallelism(_parallelism)
            .WithSalt(salt);

        var argon2 = new Argon2BytesGenerator();
        argon2.Init(parameters.Build());

        var output = new byte[outputLength];
        argon2.GenerateBytes(password, output, 0, outputLength);

        return output;
    }
}
