using Cryptography.Algorithms.Digest.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public sealed class Blake2s256 : Blake2AlgorithmBase
{
    public Blake2s256()
        : base("BLAKE2S-256", 32, 32, 8,
            static (key, length, salt, personalization) => new Blake2sDigest(key, length, salt, personalization)) { }
}
