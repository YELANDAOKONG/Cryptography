using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Derivation;

public class Argon2Id : IDerivationAlgorithm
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
        _iterations = iterations;
        _memory = memoryKb;
        _parallelism = parallelism;
    }

    public string Identifier() => "ARGON2ID";

    public byte[] GenerateSalt(int length = 16) => RandomNumberGenerator.GetBytes(length);

    public byte[] DeriveKey(byte[] inputKeyMaterial, byte[]? salt = null, int outputLength = 32, byte[]? info = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);
        
        if (salt is null || salt.Length < 8)
            throw new ArgumentException("Salt must be at least 8 bytes for Argon2.", nameof(salt));

        var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithIterations(_iterations)
            .WithMemoryAsKB(_memory)
            .WithParallelism(_parallelism)
            .WithSalt(salt);

        // Optional: Map 'info' to Secret or Additional data if required, 
        // usually 'info' in generic KDFs maps to Additional data in Argon2.
        if (info != null && info.Length > 0)
        {
            parameters.WithAdditional(info);
        }

        var argon2 = new Argon2BytesGenerator();
        argon2.Init(parameters.Build());

        var output = new byte[outputLength];
        argon2.GenerateBytes(inputKeyMaterial, output, 0, outputLength);

        return output;
    }
}
