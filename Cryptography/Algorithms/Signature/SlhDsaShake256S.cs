using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaShake256S : SlhDsaAlgorithmBase
{
    public SlhDsaShake256S()
        : base(SlhDsaParameters.slh_dsa_shake_256s, false, "SLH-DSA-SHAKE-256S") { }
}
