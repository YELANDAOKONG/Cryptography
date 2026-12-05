using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;

namespace Cryptography.Algorithms.Digest.Base;

/// <summary>Provides sequential BLAKE2 hashing with optional key, salt and personalization.</summary>
public abstract class Blake2AlgorithmBase : IDigestAlgorithm
{
    private readonly Func<byte[]?, int, byte[]?, byte[]?, IDigest> _createDigest;

    protected Blake2AlgorithmBase(
        string identifier,
        int digestSizeBytes,
        int maximumDigestSizeBytes,
        int saltAndPersonalizationSizeBytes,
        Func<byte[]?, int, byte[]?, byte[]?, IDigest> createDigest)
    {
        Identifier = identifier;
        DigestSizeBytes = digestSizeBytes;
        MaximumDigestSizeBytes = maximumDigestSizeBytes;
        SaltAndPersonalizationSizeBytes = saltAndPersonalizationSizeBytes;
        _createDigest = createDigest;
    }

    public string Identifier { get; }
    public int DigestSizeBytes { get; }
    public int MaximumDigestSizeBytes { get; }
    public int MaximumKeySizeBytes => MaximumDigestSizeBytes;
    public int SaltAndPersonalizationSizeBytes { get; }

    public byte[] Compute(byte[] data) => Compute(data, DigestSizeBytes);

    public byte[] Compute(Stream inputStream) => Compute(inputStream, DigestSizeBytes);

    public byte[] Compute(
        byte[] data, int outputLength, byte[]? key = null, byte[]? salt = null, byte[]? personalization = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var digest = CreateDigest(outputLength, key, salt, personalization);
        digest.BlockUpdate(data);
        var output = new byte[outputLength];
        digest.DoFinal(output);
        return output;
    }

    public byte[] Compute(
        Stream inputStream, int outputLength, byte[]? key = null, byte[]? salt = null, byte[]? personalization = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        var digest = CreateDigest(outputLength, key, salt, personalization);
        Span<byte> buffer = stackalloc byte[4096];
        int bytesRead;
        while ((bytesRead = inputStream.Read(buffer)) > 0)
        {
            digest.BlockUpdate(buffer[..bytesRead]);
        }

        var output = new byte[outputLength];
        digest.DoFinal(output);
        return output;
    }

    private IDigest CreateDigest(int outputLength, byte[]? key, byte[]? salt, byte[]? personalization)
    {
        if (outputLength < 1 || outputLength > MaximumDigestSizeBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength));
        }

        if (key is not null && key.Length > MaximumKeySizeBytes)
        {
            throw new ArgumentException("The key is longer than the algorithm allows.", nameof(key));
        }

        if (salt is not null && salt.Length != SaltAndPersonalizationSizeBytes)
        {
            throw new ArgumentException("The salt has an invalid length.", nameof(salt));
        }

        if (personalization is not null && personalization.Length != SaltAndPersonalizationSizeBytes)
        {
            throw new ArgumentException("The personalization has an invalid length.", nameof(personalization));
        }

        return _createDigest(key is { Length: > 0 } ? key : null, outputLength, salt, personalization);
    }
}
