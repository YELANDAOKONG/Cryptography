using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaShake192S : SlhDsaAlgorithmBase
{
    public SlhDsaShake192S()
        : base(SlhDsaParameters.slh_dsa_shake_192s, false, "SLH-DSA-SHAKE-192S") { }
}
