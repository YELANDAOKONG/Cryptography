using Cryptography.Algorithms.Digest.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public sealed class Blake2b512 : Blake2AlgorithmBase
{
    public Blake2b512()
        : base("BLAKE2B-512", 64, 64, 16,
            static (key, length, salt, personalization) => new Blake2bDigest(key, length, salt, personalization)) { }
}
