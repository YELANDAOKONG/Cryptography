using Cryptography.Algorithms.Digest.Base;
using Cryptography.Interfaces;
using Cryptography.Models;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Digest;

public sealed class Blake3 : ShakeAlgorithmBase, IDigestAlgorithm
{
    public Blake3() : this(static () => new Blake3Digest()) { }

    private Blake3(Func<IXof> createDigest) : base(createDigest, 32, "BLAKE3") { }

    public int DigestSizeBytes => DefaultOutputSizeBytes;

    AlgorithmType IAlgorithm.Type => AlgorithmType.Digest;

    public static Blake3 WithKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32)
        {
            throw new ArgumentException("The key must be 32 bytes.", nameof(key));
        }

        var parameters = Blake3Parameters.Key(key);
        return new Blake3(() => CreateDigest(parameters));
    }

    public static Blake3 WithDerivationContext(byte[] context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var parameters = Blake3Parameters.Context(context);
        return new Blake3(() => CreateDigest(parameters));
    }

    public byte[] Compute(byte[] data) => Compute(data, DigestSizeBytes);

    public byte[] Compute(Stream inputStream) => Compute(inputStream, DigestSizeBytes);

    private static Blake3Digest CreateDigest(Blake3Parameters parameters)
    {
        var digest = new Blake3Digest();
        digest.Init(parameters);
        return digest;
    }
}
