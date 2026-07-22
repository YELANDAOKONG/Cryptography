using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaShake256F : SlhDsaAlgorithmBase
{
    public HashSlhDsaShake256F()
        : base(SlhDsaParameters.slh_dsa_shake_256f_with_shake256, true, "HASHSLH-DSA-SHAKE-256F-WITH-SHAKE256") { }
}
