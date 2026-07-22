using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaSha2192S : SlhDsaAlgorithmBase
{
    public HashSlhDsaSha2192S()
        : base(SlhDsaParameters.slh_dsa_sha2_192s_with_sha512, true, "HASHSLH-DSA-SHA2-192S-WITH-SHA512") { }
}
