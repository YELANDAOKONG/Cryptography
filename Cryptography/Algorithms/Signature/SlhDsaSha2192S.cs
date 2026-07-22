using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaSha2192S : SlhDsaAlgorithmBase
{
    public SlhDsaSha2192S()
        : base(SlhDsaParameters.slh_dsa_sha2_192s, false, "SLH-DSA-SHA2-192S") { }
}
