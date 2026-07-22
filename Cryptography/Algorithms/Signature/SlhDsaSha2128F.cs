using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaSha2128F : SlhDsaAlgorithmBase
{
    public SlhDsaSha2128F()
        : base(SlhDsaParameters.slh_dsa_sha2_128f, false, "SLH-DSA-SHA2-128F") { }
}
