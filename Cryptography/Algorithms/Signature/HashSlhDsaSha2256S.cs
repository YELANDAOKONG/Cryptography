using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaSha2256S : SlhDsaAlgorithmBase
{
    public HashSlhDsaSha2256S()
        : base(SlhDsaParameters.slh_dsa_sha2_256s_with_sha512, true, "HASHSLH-DSA-SHA2-256S-WITH-SHA512") { }
}
