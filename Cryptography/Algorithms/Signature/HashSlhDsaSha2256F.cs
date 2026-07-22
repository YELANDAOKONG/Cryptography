using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaSha2256F : SlhDsaAlgorithmBase
{
    public HashSlhDsaSha2256F()
        : base(SlhDsaParameters.slh_dsa_sha2_256f_with_sha512, true, "HASHSLH-DSA-SHA2-256F-WITH-SHA512") { }
}
