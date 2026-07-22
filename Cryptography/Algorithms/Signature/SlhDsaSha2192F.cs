using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaSha2192F : SlhDsaAlgorithmBase
{
    public SlhDsaSha2192F()
        : base(SlhDsaParameters.slh_dsa_sha2_192f, false, "SLH-DSA-SHA2-192F") { }
}
