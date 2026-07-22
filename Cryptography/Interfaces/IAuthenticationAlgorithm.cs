using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IAuthenticationAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Authentication;

    /// <summary>
    /// Computes the authentication tag (MAC) for the given data using the specified key.
    /// </summary>
    /// <param name="key">The secret key.</param>
    /// <param name="data">The message to authenticate.</param>
    /// <param name="outputLength">The desired length of the MAC in bytes. If null, uses the algorithm's default length.</param>
    /// <returns>The authentication tag.</returns>
    byte[] Compute(byte[] key, byte[] data, int? outputLength = null);

    byte[] Compute(byte[] key, Stream inputStream, int? outputLength = null);
}