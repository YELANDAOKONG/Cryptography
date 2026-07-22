using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaShake192F : SlhDsaAlgorithmBase
{
    public SlhDsaShake192F()
        : base(SlhDsaParameters.slh_dsa_shake_192f, false, "SLH-DSA-SHAKE-192F") { }
}
