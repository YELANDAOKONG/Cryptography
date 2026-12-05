using Cryptography.Enums;

namespace Cryptography.Entities;

/// <summary>
/// The metadata and authentication tag for an encrypted private key.
/// </summary>
public sealed record PrivateKeyEncryption
{
    internal const int MaximumParameterCount = 64;

    public required EncryptionAlgorithms Algorithm { get; init; }

    public required DerivationAlgorithms KdfAlgorithm { get; init; }

    public required IReadOnlyDictionary<string, long> KdfParameters { get; init; }

    public required byte[] Salt { get; init; }

    public required byte[] Nonce { get; init; }

    public required byte[] Tag { get; init; }

    internal bool IsComplete =>
        KdfParameters is { Count: > 0 and <= MaximumParameterCount }
        && Salt is { Length: > 0 }
        && Nonce is { Length: > 0 }
        && Tag is { Length: > 0 };
}
