using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaSha2128S : SlhDsaAlgorithmBase
{
    public HashSlhDsaSha2128S()
        : base(SlhDsaParameters.slh_dsa_sha2_128s_with_sha256, true, "HASHSLH-DSA-SHA2-128S-WITH-SHA256") { }
}
