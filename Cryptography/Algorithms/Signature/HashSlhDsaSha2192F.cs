using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaSha2192F : SlhDsaAlgorithmBase
{
    public HashSlhDsaSha2192F()
        : base(SlhDsaParameters.slh_dsa_sha2_192f_with_sha512, true, "HASHSLH-DSA-SHA2-192F-WITH-SHA512") { }
}
