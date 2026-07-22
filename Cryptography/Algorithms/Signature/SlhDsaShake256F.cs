using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class SlhDsaShake256F : SlhDsaAlgorithmBase
{
    public SlhDsaShake256F()
        : base(SlhDsaParameters.slh_dsa_shake_256f, false, "SLH-DSA-SHAKE-256F") { }
}
