using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaShake128S : SlhDsaAlgorithmBase
{
    public SlhDsaShake128S()
        : base(SlhDsaParameters.slh_dsa_shake_128s, false, "SLH-DSA-SHAKE-128S") { }
}
