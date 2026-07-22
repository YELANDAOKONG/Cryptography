using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class KeyMaterialTools
{
    public static byte[] ComputeFingerprint(KeyMaterial key)
    {
        ArgumentNullException.ThrowIfNull(key);

        var digest = AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Digest,
            key.FingerprintAlgorithm) as IDigestAlgorithm
            ?? throw new NotSupportedException(
                $"Algorithm '{key.FingerprintAlgorithm}' is not a fixed-length digest algorithm.");
        return digest.Compute(key.PublicKey);
    }

    public static void UpdateFingerprint(KeyMaterial key)
    {
        ArgumentNullException.ThrowIfNull(key);
        key.Fingerprint = ComputeFingerprint(key);
    }

    public static bool HasValidFingerprint(KeyMaterial key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Fingerprint is not { Length: > 0 })
        {
            return false;
        }

        var expected = ComputeFingerprint(key);
        return CryptographicOperations.FixedTimeEquals(expected, key.Fingerprint);
    }
}
