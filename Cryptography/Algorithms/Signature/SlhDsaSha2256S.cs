using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaSha2256S : SlhDsaAlgorithmBase
{
    public SlhDsaSha2256S()
        : base(SlhDsaParameters.slh_dsa_sha2_256s, false, "SLH-DSA-SHA2-256S") { }
}
