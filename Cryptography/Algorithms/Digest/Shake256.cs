using Cryptography.Algorithms.Digest.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class Shake256 : ShakeAlgorithmBase
{
    // Default output length: 64 bytes (512 bits)
    public Shake256() : base(() => new ShakeDigest(256), 64, "SHAKE-256") { }
}
