using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaSha2128S : SlhDsaAlgorithmBase
{
    public SlhDsaSha2128S()
        : base(SlhDsaParameters.slh_dsa_sha2_128s, false, "SLH-DSA-SHA2-128S") { }
}
