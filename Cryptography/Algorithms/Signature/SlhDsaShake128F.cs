using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaShake128F : SlhDsaAlgorithmBase
{
    public SlhDsaShake128F()
        : base(SlhDsaParameters.slh_dsa_shake_128f, false, "SLH-DSA-SHAKE-128F") { }
}
