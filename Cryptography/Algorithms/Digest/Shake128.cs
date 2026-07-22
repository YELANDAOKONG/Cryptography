using Cryptography.Algorithms.Digest.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class Shake128 : ShakeAlgorithmBase
{
    // Default output length: 32 bytes (256 bits)
    public Shake128() : base(() => new ShakeDigest(128), 32, "SHAKE-128") { }
}
