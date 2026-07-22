using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaSha2256F : SlhDsaAlgorithmBase
{
    public SlhDsaSha2256F()
        : base(SlhDsaParameters.slh_dsa_sha2_256f, false, "SLH-DSA-SHA2-256F") { }
}
