using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaSha2128F : SlhDsaAlgorithmBase
{
    public HashSlhDsaSha2128F()
        : base(SlhDsaParameters.slh_dsa_sha2_128f_with_sha256, true, "HASHSLH-DSA-SHA2-128F-WITH-SHA256") { }
}
